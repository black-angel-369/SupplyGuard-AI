"""
Weekly download counts.

npm:  https://api.npmjs.org/downloads/point/last-week/<name>
      -> {"downloads": N, "start", "end", "package"} (scoped names work)
PyPI: https://pypistats.org/api/packages/<normalized>/recent
      -> {"data": {"last_day", "last_week", "last_month"}, ...}
      pypistats.org is rate-limited, so at most PYPISTATS_CONCURRENCY
      requests run at once.

Counts are cached for 24 hours. Any failure returns None, never 0:
"unknown" must not look like "unpopular".
"""

import logging
import threading

from ml_engines.package_acquisition.cache import utc_now
from ml_engines.package_acquisition.documents import InvalidDocument, load_json_object
from ml_engines.package_acquisition.http_client import Ok
from ml_engines.package_acquisition.names import (
    InvalidPackageName,
    downloads_path,
    pypi_path,
)


logger = logging.getLogger("supplyguard.acquisition.downloads")

DOWNLOADS_TTL_SECONDS = 24 * 3600

NPM_DOWNLOADS_HOST = "api.npmjs.org"

PYPISTATS_HOST = "pypistats.org"

PYPISTATS_CONCURRENCY = 1

MAX_DOWNLOADS_BYTES = 64 * 1024

PERIOD = "last-week"


def valid_count(value) -> int | None:

    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return None

    return value


class DownloadsService:

    def __init__(self, http, cache, stats=None):

        self.http = http
        self.cache = cache
        self.stats = stats
        self._pypistats_slots = threading.BoundedSemaphore(PYPISTATS_CONCURRENCY)

    def _cached(self, ecosystem: str, name: str):
        """
        (hit, count) from the cache. Offline, any cached value counts.
        """

        entry = self.cache.get_downloads(ecosystem, name, PERIOD)

        if entry is None:
            return False, None

        count, fetched_at = entry

        if self.http.offline or (utc_now() - fetched_at).total_seconds() < DOWNLOADS_TTL_SECONDS:
            return True, count

        return False, None

    def _fetch_json(self, url: str, host: str) -> dict | None:

        result = self.http.get(url, max_bytes=MAX_DOWNLOADS_BYTES, allowed_hosts={host})

        if not isinstance(result, Ok):
            return None

        try:
            return load_json_object(result.body, MAX_DOWNLOADS_BYTES)
        except InvalidDocument:
            return None

    def get_weekly_downloads(self, name: str, ecosystem: str = "npm") -> int | None:
        """
        Downloads in the last week, or None if unknown.
        """

        try:
            key = downloads_path(name) if ecosystem == "npm" else pypi_path(name)
        except InvalidPackageName:
            return None

        hit, count = self._cached(ecosystem, key)

        if hit:
            return count

        if self.http.offline:
            return None

        if ecosystem == "npm":
            data = self._fetch_json(
                f"https://{NPM_DOWNLOADS_HOST}/downloads/point/{PERIOD}/{key}",
                NPM_DOWNLOADS_HOST,
            )
            count = valid_count(data.get("downloads")) if data else None
        else:
            with self._pypistats_slots:
                data = self._fetch_json(
                    f"https://{PYPISTATS_HOST}/api/packages/{key}/recent",
                    PYPISTATS_HOST,
                )

            recent = data.get("data") if data else None
            count = valid_count(recent.get("last_week")) if isinstance(recent, dict) else None

        # Only real answers are cached; a failure is retried next time.
        if count is not None:
            self.cache.put_downloads(ecosystem, key, PERIOD, count)

        return count
