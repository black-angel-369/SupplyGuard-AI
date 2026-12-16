"""
Hardened HTTP client for package registries.

- https only, and only to allowlisted hosts. Redirects are followed by
  hand (at most MAX_REDIRECTS hops) and every hop is re-validated.
- requests.Session(trust_env=False): ambient proxy variables,
  REQUESTS_CA_BUNDLE overrides and ~/.netrc credentials are ignored,
  so no credential from the environment can be sent to a registry and
  traffic cannot be silently routed through an unexpected proxy. The
  cost is that SupplyGuard cannot be used behind a mandatory proxy.
- Connect/read timeouts, and a byte limit enforced on the bytes
  actually received (Content-Length is only a first check).
- Up to MAX_ATTEMPTS tries with exponential backoff, only for
  connection errors, 429 and 5xx; Retry-After is honored up to
  MAX_RETRY_AFTER_SECONDS.
- Offline mode returns OfflineUnavailable without touching the network.

Expected outcomes are returned as typed results, never raised.
Response bodies are never logged.
"""

import logging
import threading
import time
from dataclasses import dataclass, field
from email.utils import parsedate_to_datetime
from datetime import datetime, timezone
from urllib.parse import urljoin, urlsplit

import requests


logger = logging.getLogger("supplyguard.acquisition.http")

ACQUISITION_VERSION = "2.0"

USER_AGENT = f"SupplyGuard/{ACQUISITION_VERSION} (academic research)"

MAX_REDIRECTS = 3

MAX_ATTEMPTS = 3

MAX_RETRY_AFTER_SECONDS = 10.0

BACKOFF_BASE_SECONDS = 0.5

CHUNK_SIZE = 64 * 1024

REDIRECT_STATUSES = {301, 302, 303, 307, 308}

# Response headers callers may need; others are dropped.
KEPT_HEADERS = ("etag", "content-type", "content-length", "last-modified", "retry-after")


# ============================================================
# RESULTS
# ============================================================

@dataclass(frozen=True)
class HttpResult:

    url: str

    kind = "result"

    @property
    def ok(self) -> bool:
        return False

    def to_dict(self) -> dict:
        return {"kind": self.kind, "url": self.url}


@dataclass(frozen=True)
class Ok(HttpResult):

    body: bytes = field(default=b"", repr=False)
    headers: dict = field(default_factory=dict)
    status: int = 200

    kind = "ok"

    @property
    def ok(self) -> bool:
        return True


@dataclass(frozen=True)
class NotModified(HttpResult):

    headers: dict = field(default_factory=dict)

    kind = "not_modified"


@dataclass(frozen=True)
class NotFound(HttpResult):

    kind = "not_found"


@dataclass(frozen=True)
class Gone(HttpResult):

    kind = "gone"


@dataclass(frozen=True)
class TooLarge(HttpResult):

    limit: int = 0

    kind = "too_large"


@dataclass(frozen=True)
class Blocked(HttpResult):

    reason: str = ""

    kind = "blocked"


@dataclass(frozen=True)
class Timeout(HttpResult):

    kind = "timeout"


@dataclass(frozen=True)
class Error(HttpResult):

    reason: str = ""
    status: int | None = None

    kind = "error"


@dataclass(frozen=True)
class OfflineUnavailable(HttpResult):

    kind = "offline"


# ============================================================
# CLIENT
# ============================================================

@dataclass
class HttpStats:
    """
    Per-client counters (thread-safe through the client's lock).
    """

    requests: int = 0
    bytes_downloaded: int = 0
    failures: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "requests": self.requests,
            "bytes_downloaded": self.bytes_downloaded,
            "failures": dict(self.failures),
        }


def host_of(url: str) -> str | None:
    """
    Lower-cased host of an https URL with no userinfo and no
    non-default port; None otherwise.
    """

    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        return None

    if parts.scheme != "https" or not parts.hostname:
        return None

    if parts.username or parts.password or port not in (None, 443):
        return None

    return parts.hostname.lower()


def parse_retry_after(value: str | None, now: datetime | None = None) -> float | None:
    """
    Seconds from a Retry-After header (delta-seconds or HTTP date),
    capped at MAX_RETRY_AFTER_SECONDS; None if absent or invalid.
    """

    if not value:
        return None

    value = value.strip()

    try:
        seconds = float(value)
    except ValueError:
        try:
            moment = parsedate_to_datetime(value)
        except (TypeError, ValueError):
            return None

        if moment.tzinfo is None:
            moment = moment.replace(tzinfo=timezone.utc)

        seconds = (moment - (now or datetime.now(timezone.utc))).total_seconds()

    if seconds != seconds:  # NaN
        return None

    return min(max(seconds, 0.0), MAX_RETRY_AFTER_SECONDS)


class RegistryHttpClient:

    def __init__(
        self,
        allowed_hosts,
        timeout_seconds: float = 15,
        offline: bool = False,
        session: requests.Session | None = None,
        sleep=time.sleep,
    ):
        """
        allowed_hosts: every host this client may contact. Each call
        can narrow it further (e.g. downloads-only hosts).
        session: injectable for tests (a fake transport adapter);
        trust_env is forced to False either way.
        """

        self.allowed_hosts = frozenset(host.lower() for host in allowed_hosts)
        self.timeout = (timeout_seconds, timeout_seconds)
        self.offline = offline
        self.session = session or requests.Session()
        self.session.trust_env = False
        self.session.headers.update({"User-Agent": USER_AGENT})
        self._sleep = sleep
        self._lock = threading.Lock()
        self.stats = HttpStats()

    def _record(self, result: HttpResult, received: int = 0) -> HttpResult:

        with self._lock:
            self.stats.requests += 1
            self.stats.bytes_downloaded += received

            if not result.ok and result.kind != "not_modified":
                self.stats.failures[result.kind] = self.stats.failures.get(result.kind, 0) + 1

        return result

    def check_url(self, url: str, allowed_hosts=None) -> Blocked | None:
        """
        Blocked if url is not https to an allowed host, else None.
        """

        allowed = self.allowed_hosts if allowed_hosts is None else (
            frozenset(host.lower() for host in allowed_hosts) & self.allowed_hosts
        )

        host = host_of(url)

        if host is None:
            return Blocked(url=url, reason="only plain https URLs on the default port are allowed")

        if host not in allowed:
            return Blocked(url=url, reason=f"host {host} is not allowlisted")

        return None

    def _send(self, url: str, headers: dict):
        """
        One request with retries. Returns (response or None, result
        or None).
        """

        last_failure = None

        for attempt in range(MAX_ATTEMPTS):

            delay = BACKOFF_BASE_SECONDS * (2 ** attempt)

            try:
                response = self.session.get(
                    url,
                    headers=headers,
                    timeout=self.timeout,
                    allow_redirects=False,
                    stream=True,
                )

            except requests.exceptions.ConnectTimeout:
                last_failure = Timeout(url=url)
            except requests.exceptions.ReadTimeout:
                return None, Timeout(url=url)
            except requests.exceptions.ConnectionError:
                last_failure = Error(url=url, reason="connection failed")
            except requests.exceptions.RequestException as exc:
                return None, Error(url=url, reason=type(exc).__name__)

            else:

                if response.status_code == 429 or response.status_code >= 500:

                    retry_after = parse_retry_after(response.headers.get("Retry-After"))
                    status = response.status_code
                    response.close()
                    last_failure = Error(url=url, reason="registry error", status=status)

                    if attempt + 1 < MAX_ATTEMPTS:
                        self._sleep(retry_after if retry_after is not None else delay)
                    continue

                return response, None

            if attempt + 1 < MAX_ATTEMPTS:
                self._sleep(delay)

        return None, last_failure

    def get(
        self,
        url: str,
        max_bytes: int,
        allowed_hosts=None,
        headers: dict | None = None,
    ) -> HttpResult:
        """
        GET url and return Ok(body) or a typed failure. Never raises
        for network or registry problems.
        """

        if self.offline:
            return OfflineUnavailable(url=url)

        request_headers = dict(headers or {})

        for _ in range(MAX_REDIRECTS + 1):

            blocked = self.check_url(url, allowed_hosts)

            if blocked is not None:
                return self._record(blocked)

            response, failure = self._send(url, request_headers)

            if failure is not None:
                return self._record(failure)

            status = response.status_code

            if status in REDIRECT_STATUSES:

                location = response.headers.get("Location")
                response.close()

                if not location:
                    return self._record(Error(url=url, reason="redirect without Location", status=status))

                url = urljoin(url, location)
                continue

            if status == 304:
                kept = self._headers(response)
                response.close()
                return self._record(NotModified(url=url, headers=kept))

            if status == 404:
                response.close()
                return self._record(NotFound(url=url))

            if status == 410:
                response.close()
                return self._record(Gone(url=url))

            if not 200 <= status < 300:
                response.close()
                return self._record(Error(url=url, reason="unexpected status", status=status))

            return self._read(response, url, max_bytes)

        return self._record(Blocked(url=url, reason=f"more than {MAX_REDIRECTS} redirects"))

    @staticmethod
    def _headers(response) -> dict:

        return {
            name: response.headers[name]
            for name in KEPT_HEADERS
            if name in response.headers
        }

    def _read(self, response, url: str, max_bytes: int) -> HttpResult:

        kept = self._headers(response)
        declared = kept.get("content-length")

        try:
            if declared is not None and int(declared) > max_bytes:
                response.close()
                return self._record(TooLarge(url=url, limit=max_bytes))
        except ValueError:
            pass

        chunks = []
        received = 0

        try:
            for chunk in response.iter_content(CHUNK_SIZE):

                received += len(chunk)

                if received > max_bytes:
                    response.close()
                    return self._record(TooLarge(url=url, limit=max_bytes), received)

                chunks.append(chunk)

        except requests.exceptions.ReadTimeout:
            return self._record(Timeout(url=url), received)
        except (requests.exceptions.RequestException, OSError) as exc:
            return self._record(Error(url=url, reason=type(exc).__name__), received)
        finally:
            response.close()

        return self._record(
            Ok(url=url, body=b"".join(chunks), headers=kept, status=response.status_code),
            received,
        )
