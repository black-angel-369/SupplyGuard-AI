"""
HTTP and logging hardening (Phase 10). Threat model and test map:
docs/upgrade/SECURITY_REVIEW.md.

- SecurityHeadersMiddleware: X-Content-Type-Options: nosniff and
  X-Frame-Options: DENY on every response; Cache-Control: no-store on
  every /api/ response (scan results and reports are private); a
  Content-Security-Policy on HTML responses (the API serves HTML only
  for /docs and /redoc).
- RateLimiter: an in-memory sliding window per client IP, used for
  POST /api/v2/scans (429 with Retry-After when exceeded).
- ControlCharacterFilter: strips CR / LF and other control characters
  from interpolated log arguments, so a package name or file name can
  never forge a log line (log injection).
"""

import logging
import re
import threading
import time
from collections import deque


# /docs and /redoc load their assets from cdn.jsdelivr.net.
HTML_CSP = (
    "default-src 'self'; "
    "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
    "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
    "img-src 'self' data: https://fastapi.tiangolo.com; "
    "frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
)


class SecurityHeadersMiddleware:
    """
    Pure ASGI middleware (streams bodies untouched).
    """

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):

        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        is_api = scope.get("path", "").startswith("/api/")

        async def send_with_headers(message):

            if message["type"] == "http.response.start":
                headers = [(key, value) for key, value in message.get("headers", [])]
                names = {key.lower() for key, _ in headers}

                def add(name, value):
                    if name not in names:
                        headers.append((name, value))

                add(b"x-content-type-options", b"nosniff")
                add(b"x-frame-options", b"DENY")
                add(b"referrer-policy", b"no-referrer")

                if is_api:
                    add(b"cache-control", b"no-store")

                content_type = dict(headers).get(b"content-type", b"")

                if content_type.startswith(b"text/html"):
                    add(b"content-security-policy", HTML_CSP.encode("ascii"))

                message = {**message, "headers": headers}

            await send(message)

        await self.app(scope, receive, send_with_headers)


class RateLimiter:
    """
    At most `limit` hits per `window_seconds` per key (client IP).
    Thread-safe; state is in memory and per process.
    """

    def __init__(self, limit, window_seconds=60.0, clock=time.monotonic):

        self.limit = int(limit)
        self.window = float(window_seconds)
        self.clock = clock
        self._hits = {}
        self._lock = threading.Lock()

    def check(self, key):
        """
        (allowed, retry_after_seconds). Records the hit when allowed.
        """

        now = self.clock()

        with self._lock:
            hits = self._hits.setdefault(key, deque())

            while hits and now - hits[0] >= self.window:
                hits.popleft()

            if len(hits) >= self.limit:
                return False, max(1, int(self.window - (now - hits[0])) + 1)

            hits.append(now)

            # Forget idle clients so the table cannot grow without bound.
            if len(self._hits) > 10_000:
                for client in [client for client, values in self._hits.items() if not values]:
                    del self._hits[client]

            return True, 0


CONTROL_CHARACTERS = re.compile(r"[\x00-\x1f\x7f-\x9f  ]")


def strip_control_characters(value):

    return CONTROL_CHARACTERS.sub("?", value) if isinstance(value, str) else value


class ControlCharacterFilter(logging.Filter):
    """
    Replace control characters in interpolated log arguments with "?".
    Records logged with extra={"supplyguard_multiline": True} (the
    traceback helpers) keep their newlines.
    """

    def filter(self, record):

        if getattr(record, "supplyguard_multiline", False) or not record.args:
            return True

        if isinstance(record.args, dict):
            record.args = {key: strip_control_characters(value) for key, value in record.args.items()}
        else:
            record.args = tuple(strip_control_characters(value) for value in record.args)

        return True
