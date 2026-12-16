"""
Cached registry-document fetching shared by the npm and PyPI adapters,
plus JSON and privacy helpers.

fetch_document() applies, in order:
  1. offline mode: cache only (stale entries are used; nothing expires)
  2. a fresh cache entry (younger than the TTL)
  3. a conditional GET (If-None-Match with the stored ETag)
  4. on a network failure, a stale cache entry if there is one

Documents are stored after `transform` (trim + email removal), so the
cache never holds the raw registry body.
"""

import json
import logging
import re
from dataclasses import dataclass

from ml_engines.package_acquisition.http_client import (
    NotFound,
    NotModified,
    Gone,
    Ok,
)
from ml_engines.package_acquisition.models import Unavailable


logger = logging.getLogger("supplyguard.acquisition")

EMAIL = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)+")

EMAIL_PLACEHOLDER = "[email removed]"

MAX_JSON_DEPTH = 64

# Negative ("not found") entries are re-checked after this long.
NEGATIVE_TTL_SECONDS = 3600


class InvalidDocument(ValueError):
    """
    A registry response that is not a JSON object within limits.
    """


@dataclass(frozen=True)
class FetchedDocument:

    data: dict
    source: str  # network | cache | stale_cache


def load_json_object(body: bytes, max_bytes: int) -> dict:
    """
    Parse body as a JSON object of at most max_bytes and nesting depth
    MAX_JSON_DEPTH. Raises InvalidDocument (without echoing content).
    """

    if len(body) > max_bytes:
        raise InvalidDocument("document is larger than the configured limit")

    try:
        data = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError):
        raise InvalidDocument("document is not valid JSON") from None

    if not isinstance(data, dict):
        raise InvalidDocument("document root is not a JSON object")

    if depth(data) > MAX_JSON_DEPTH:
        raise InvalidDocument("document is nested too deeply")

    return data


def depth(value, limit: int = MAX_JSON_DEPTH + 1) -> int:
    """
    Nesting depth of a JSON value (iterative; stops at limit).
    """

    deepest = 0
    stack = [(value, 1)]

    while stack:

        current, level = stack.pop()
        deepest = max(deepest, level)

        if deepest >= limit:
            return deepest

        if isinstance(current, dict):
            stack.extend((child, level + 1) for child in current.values())
        elif isinstance(current, list):
            stack.extend((child, level + 1) for child in current)

    return deepest


def scrub_emails(value):
    """
    Copy of a JSON value with every "email"/"*_email" key removed and
    email addresses inside strings replaced.
    """

    if isinstance(value, dict):
        return {
            key: scrub_emails(child)
            for key, child in value.items()
            if not (isinstance(key, str) and (key.lower() == "email" or key.lower().endswith("_email")))
        }

    if isinstance(value, list):
        return [scrub_emails(child) for child in value]

    if isinstance(value, str):
        return EMAIL.sub(EMAIL_PLACEHOLDER, value)

    return value


def truncate(value, limit: int):
    """
    value if it is a string of at most limit characters, a truncated
    copy if longer, None if it is not a string.
    """

    if not isinstance(value, str):
        return None

    return value if len(value) <= limit else value[: limit - 1] + "…"


def encode(data: dict) -> bytes:

    return json.dumps(data, separators=(",", ":"), sort_keys=True).encode("utf-8")


def fetch_document(
    http,
    cache,
    *,
    ecosystem: str,
    name: str,
    kind: str,
    url: str,
    max_bytes: int,
    ttl_seconds: float,
    allowed_hosts,
    transform,
    headers: dict | None = None,
    stats=None,
):
    """
    FetchedDocument (trimmed data) or Unavailable. Never raises for
    registry or network problems.
    """

    cached = cache.get_document(ecosystem, name, kind)

    def from_cache(source):

        if cached.status == "not_found":
            return Unavailable("not_found")

        if cached.status == "gone":
            return Unavailable("gone")

        if stats is not None:
            stats.count("metadata_cache_hits")

        return FetchedDocument(json.loads(cached.body), source)

    if http.offline:
        return from_cache("cache") if cached is not None else Unavailable("offline")

    if cached is not None:

        ttl = NEGATIVE_TTL_SECONDS if cached.status != "ok" else ttl_seconds

        if cached.age_seconds() < ttl:
            return from_cache("cache")

    request_headers = dict(headers or {})

    if cached is not None and cached.status == "ok" and cached.etag:
        request_headers["If-None-Match"] = cached.etag

    if stats is not None:
        stats.count("metadata_cache_misses")

    result = http.get(url, max_bytes=max_bytes, allowed_hosts=allowed_hosts, headers=request_headers)

    if isinstance(result, NotModified) and cached is not None and cached.status == "ok":
        cache.touch_document(ecosystem, name, kind)
        return from_cache("cache")

    if isinstance(result, NotFound):
        cache.put_document(ecosystem, name, kind, None, status="not_found")
        return Unavailable("not_found")

    if isinstance(result, Gone):
        cache.put_document(ecosystem, name, kind, None, status="gone")
        return Unavailable("gone")

    if isinstance(result, Ok):

        try:
            data = transform(load_json_object(result.body, max_bytes))
        except InvalidDocument as exc:
            logger.warning("Registry returned an invalid %s document: %s", kind, exc)
            return Unavailable("invalid_response", str(exc))

        cache.put_document(ecosystem, name, kind, encode(data), etag=result.headers.get("etag"))
        return FetchedDocument(data, "network")

    # Timeout, error, too large, blocked: fall back to a stale copy.
    if cached is not None and cached.status == "ok":
        return from_cache("stale_cache")

    return Unavailable(result.kind)
