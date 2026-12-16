import io
import socket

import pytest
import requests

from ml_engines.package_acquisition.fake_registry import FakeRegistry, session_for
from ml_engines.package_acquisition.http_client import (
    MAX_RETRY_AFTER_SECONDS,
    USER_AGENT,
    Blocked,
    Error,
    Gone,
    NotFound,
    NotModified,
    OfflineUnavailable,
    Ok,
    RegistryHttpClient,
    Timeout,
    TooLarge,
    parse_retry_after,
)


HOSTS = {"registry.npmjs.org", "api.npmjs.org"}

BASE = "https://registry.npmjs.org"


@pytest.fixture
def registry():
    return FakeRegistry()


@pytest.fixture
def sleeps():
    return []


@pytest.fixture
def client(registry, sleeps):
    return RegistryHttpClient(HOSTS, timeout_seconds=5, session=session_for(registry), sleep=sleeps.append)


def test_ok_returns_body_and_kept_headers(client, registry):

    registry.add(f"{BASE}/express", b'{"name":"express"}', headers={"ETag": 'W/"1"', "X-Secret": "s"})

    result = client.get(f"{BASE}/express", max_bytes=1000)

    assert isinstance(result, Ok)
    assert result.body == b'{"name":"express"}'
    assert result.headers == {"etag": 'W/"1"'}


def test_user_agent_and_no_environment_trust(client, registry, monkeypatch):

    seen = {}

    def handler(request):
        seen.update(request.headers)
        return 200, b"{}", {}

    registry.add_handler(f"{BASE}/x", handler)
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.invalid:3128")

    assert client.get(f"{BASE}/x", max_bytes=100).ok
    assert seen["User-Agent"] == USER_AGENT
    assert client.session.trust_env is False


@pytest.mark.parametrize("status, kind", [(404, NotFound), (410, Gone), (403, Error), (304, NotModified)])
def test_status_mapping(client, registry, status, kind):

    registry.add(f"{BASE}/x", b"", status=status)

    assert isinstance(client.get(f"{BASE}/x", max_bytes=100), kind)


# ------------------------------------------------------------
# ALLOWLIST AND REDIRECTS
# ------------------------------------------------------------

@pytest.mark.parametrize("url", [
    "http://registry.npmjs.org/x",
    "https://evil.example.com/x",
    "https://registry.npmjs.org.evil.com/x",
    "https://user:pw@registry.npmjs.org/x",
    "https://registry.npmjs.org:8443/x",
    "ftp://registry.npmjs.org/x",
    "file:///etc/passwd",
])
def test_non_allowlisted_urls_are_blocked_without_a_request(client, registry, url):

    result = client.get(url, max_bytes=100)

    assert isinstance(result, Blocked)
    assert registry.calls == []


def test_redirect_to_non_allowlisted_host_is_blocked(client, registry):

    registry.add(f"{BASE}/x", status=302, headers={"Location": "https://evil.example.com/payload"})

    result = client.get(f"{BASE}/x", max_bytes=100)

    assert isinstance(result, Blocked)
    assert "evil.example.com" in result.reason
    assert registry.calls == [f"{BASE}/x"]


def test_redirect_to_http_is_blocked(client, registry):

    registry.add(f"{BASE}/x", status=301, headers={"Location": "http://registry.npmjs.org/x"})

    assert isinstance(client.get(f"{BASE}/x", max_bytes=100), Blocked)


def test_allowed_redirects_are_followed_relative_and_absolute(client, registry):

    registry.add(f"{BASE}/a", status=301, headers={"Location": "/b"})
    registry.add(f"{BASE}/b", status=307, headers={"Location": "https://api.npmjs.org/c"})
    registry.add("https://api.npmjs.org/c", b"done")

    result = client.get(f"{BASE}/a", max_bytes=100)

    assert result.ok and result.body == b"done"
    assert result.url == "https://api.npmjs.org/c"


def test_too_many_redirects(client, registry):

    for index in range(5):
        registry.add(f"{BASE}/r{index}", status=302, headers={"Location": f"/r{index + 1}"})

    result = client.get(f"{BASE}/r0", max_bytes=100)

    assert isinstance(result, Blocked)
    assert "redirects" in result.reason
    assert len(registry.calls) == 4


def test_per_call_host_restriction(client, registry):

    registry.add("https://api.npmjs.org/x", b"{}")

    assert isinstance(client.get("https://api.npmjs.org/x", 100, allowed_hosts={"registry.npmjs.org"}), Blocked)
    assert client.get("https://api.npmjs.org/x", 100, allowed_hosts={"api.npmjs.org"}).ok


def test_per_call_hosts_cannot_widen_the_allowlist(client):

    assert isinstance(client.get("https://evil.example.com/x", 100, allowed_hosts={"evil.example.com"}), Blocked)


# ------------------------------------------------------------
# SIZE LIMITS
# ------------------------------------------------------------

def test_content_length_over_limit_is_refused_before_reading(client, registry):

    registry.add(f"{BASE}/big", b"x" * 10, headers={"Content-Length": "999999"})

    assert isinstance(client.get(f"{BASE}/big", max_bytes=1000), TooLarge)


def test_oversized_body_is_aborted_mid_stream(client, registry):

    class Endless(io.RawIOBase):
        reads = 0

        def readable(self):
            return True

        def readinto(self, buffer):
            Endless.reads += 1
            buffer[: len(buffer)] = b"a" * len(buffer)
            return len(buffer)

    def handler(request):
        return 200, b"", {}

    registry.add_handler(f"{BASE}/stream", handler)
    original_send = registry.send

    def send(request, **kwargs):
        response = original_send(request, **kwargs)
        response.raw = Endless()
        return response

    registry.send = send

    result = client.get(f"{BASE}/stream", max_bytes=200_000)

    assert isinstance(result, TooLarge)
    assert Endless.reads < 50
    assert client.stats.bytes_downloaded <= 200_000 + 64 * 1024


def test_lying_content_length_is_enforced_on_actual_bytes(client, registry):

    registry.add(f"{BASE}/liar", b"x" * 5000, headers={"Content-Length": "10"})

    assert isinstance(client.get(f"{BASE}/liar", max_bytes=1000), TooLarge)


# ------------------------------------------------------------
# RETRIES
# ------------------------------------------------------------

def test_429_with_retry_after_is_retried(client, registry, sleeps):

    responses = iter([(429, b"", {"Retry-After": "3"}), (200, b"ok", {})])
    registry.add_handler(f"{BASE}/x", lambda request: next(responses))

    result = client.get(f"{BASE}/x", max_bytes=100)

    assert result.ok
    assert sleeps == [3.0]


def test_retry_after_is_capped(client, registry, sleeps):

    responses = iter([(503, b"", {"Retry-After": "3600"}), (200, b"ok", {})])
    registry.add_handler(f"{BASE}/x", lambda request: next(responses))

    assert client.get(f"{BASE}/x", max_bytes=100).ok
    assert sleeps == [MAX_RETRY_AFTER_SECONDS]


def test_5xx_gives_up_after_three_attempts_with_backoff(client, registry, sleeps):

    registry.add(f"{BASE}/x", status=502)

    result = client.get(f"{BASE}/x", max_bytes=100)

    assert isinstance(result, Error)
    assert result.status == 502
    assert len(registry.calls) == 3
    assert sleeps == [0.5, 1.0]


def test_4xx_is_not_retried(client, registry):

    registry.add(f"{BASE}/x", status=400)

    client.get(f"{BASE}/x", max_bytes=100)

    assert len(registry.calls) == 1


def test_connection_errors_are_retried(client, registry, sleeps):

    attempts = []

    def handler(request):
        attempts.append(1)
        if len(attempts) < 3:
            raise requests.exceptions.ConnectionError("refused")
        return 200, b"ok", {}

    registry.add_handler(f"{BASE}/x", handler)

    assert client.get(f"{BASE}/x", max_bytes=100).ok
    assert len(attempts) == 3


def test_read_timeout(client, registry):

    def handler(request):
        raise requests.exceptions.ReadTimeout("slow")

    registry.add_handler(f"{BASE}/x", handler)

    assert isinstance(client.get(f"{BASE}/x", max_bytes=100), Timeout)
    assert len(registry.calls) == 1


def test_connect_timeout_after_retries(client, registry):

    def handler(request):
        raise requests.exceptions.ConnectTimeout("slow")

    registry.add_handler(f"{BASE}/x", handler)

    assert isinstance(client.get(f"{BASE}/x", max_bytes=100), Timeout)
    assert len(registry.calls) == 3


@pytest.mark.parametrize("value, expected", [
    ("2", 2.0),
    ("0", 0.0),
    ("-5", 0.0),
    ("999", MAX_RETRY_AFTER_SECONDS),
    ("soon", None),
    (None, None),
    ("Wed, 21 Oct 2015 07:28:00 GMT", 0.0),
])
def test_parse_retry_after(value, expected):

    assert parse_retry_after(value) == expected


# ------------------------------------------------------------
# OFFLINE
# ------------------------------------------------------------

def test_offline_mode_makes_zero_socket_calls(registry, monkeypatch):

    def no_sockets(*args, **kwargs):
        raise AssertionError("offline mode opened a socket")

    monkeypatch.setattr(socket, "socket", no_sockets)
    monkeypatch.setattr(socket, "create_connection", no_sockets)

    # A real session (no fake transport) would need a socket.
    client = RegistryHttpClient(HOSTS, offline=True)

    result = client.get(f"{BASE}/express", max_bytes=100)

    assert isinstance(result, OfflineUnavailable)
    assert client.stats.requests == 0


def test_bodies_never_appear_in_logs(client, registry, caplog):

    registry.add(f"{BASE}/x", b"SECRET-BODY-CONTENT")

    with caplog.at_level("DEBUG", logger="supplyguard"):
        client.get(f"{BASE}/x", max_bytes=100)

    assert "SECRET" not in caplog.text
