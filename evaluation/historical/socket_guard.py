"""
Network guard for historical runs (Phase 9) and offline integration
tests (Phase 10).

Runs are offline: the Phase 2 offline mode means no code path should
open a connection, and this guard enforces it. While active, opening an
outbound connection or resolving a host raises NetworkBlocked, so an
accidental network call fails loudly instead of fetching anything.

allow_loopback=True (Phase 10) still blocks every external host but
lets connections to 127.0.0.1 / ::1 / localhost through: on Windows the
asyncio event loop (used by FastAPI's TestClient) connects a loopback
socket pair to itself.
"""

import contextlib
import socket

LOOPBACK_HOSTS = {"127.0.0.1", "::1", "localhost"}


class NetworkBlocked(RuntimeError):
    """
    A network operation was attempted inside the guard.
    """


def is_loopback(address) -> bool:

    host = address[0] if isinstance(address, tuple) and address else address

    return isinstance(host, str) and host in LOOPBACK_HOSTS


@contextlib.contextmanager
def block_network(allow_loopback: bool = False):

    original = {
        "connect": socket.socket.connect,
        "connect_ex": socket.socket.connect_ex,
        "create_connection": socket.create_connection,
        "getaddrinfo": socket.getaddrinfo,
    }

    def refuse(*_args, **_kwargs):
        raise NetworkBlocked("network access is blocked during historical validation runs")

    def guarded(name, address_index):

        def call(*args, **kwargs):
            if allow_loopback and len(args) > address_index and is_loopback(args[address_index]):
                return original[name](*args, **kwargs)
            return refuse()

        return call

    socket.socket.connect = guarded("connect", 1)
    socket.socket.connect_ex = guarded("connect_ex", 1)
    socket.create_connection = guarded("create_connection", 0)
    socket.getaddrinfo = guarded("getaddrinfo", 0)

    try:
        yield
    finally:
        socket.socket.connect = original["connect"]
        socket.socket.connect_ex = original["connect_ex"]
        socket.create_connection = original["create_connection"]
        socket.getaddrinfo = original["getaddrinfo"]
