"""Security regression tests for plain-HTTP handling in the network guard.

Original finding (milestone 1 review): the guard rewrote only the *first* response
head to ``Connection: close``. A hostile server could send an interim ``1xx``
response first, keep its real response ``keep-alive``, and hold the connection
open. Any further request the browser wrote to that proxy connection, possibly
for a different host and carrying that host's cookies, was forwarded to the
hostile server.

Required behaviour after the fix:

* exactly one request is forwarded per upstream connection;
* any further client bytes (pipelined or reused-connection requests) are never
  forwarded, and the connection is closed;
* the *final* response head always says ``Connection: close``, however many
  interim responses precede it and however its connection headers are spelt;
* malformed, oversized or ambiguous responses are not passed through.
"""

from __future__ import annotations

import socket
import threading
import time
from collections.abc import Iterator

import pytest

from creepy_crawley.network_guard import NetworkGuard
from tests.conftest import LOOPBACK_TEST_POLICY

FINAL_OK = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok"
SECOND_REQUEST = (
    b"GET http://other-host.example/secret HTTP/1.1\r\n"
    b"Host: other-host.example\r\nCookie: session=victim-cookie\r\n\r\n"
)


class HostileServer:
    """A TCP server that ignores ``Connection: close`` and never hangs up.

    It records every byte it receives so tests can assert what was forwarded.
    """

    def __init__(self, response: bytes) -> None:
        self.response = response
        self.received = bytearray()
        self.connections = 0
        self._lock = threading.Lock()
        self._sock = socket.socket()
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen()
        self._sock.settimeout(0.2)
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    @property
    def port(self) -> int:
        return self._sock.getsockname()[1]

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            with self._lock:
                self.connections += 1
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn: socket.socket) -> None:
        conn.settimeout(0.2)
        responded = False
        with conn:
            while not self._stop.is_set():
                try:
                    data = conn.recv(65536)
                except TimeoutError:
                    continue
                except OSError:
                    return
                if not data:
                    return
                with self._lock:
                    self.received.extend(data)
                if not responded and b"\r\n\r\n" in bytes(self.received):
                    responded = True
                    try:
                        conn.sendall(self.response)
                    except OSError:
                        return

    def received_bytes(self) -> bytes:
        with self._lock:
            return bytes(self.received)

    def close(self) -> None:
        self._stop.set()
        self._sock.close()
        self._thread.join(timeout=2)


@pytest.fixture
def hostile() -> Iterator[type[HostileServer]]:
    servers: list[HostileServer] = []

    def make(response: bytes) -> HostileServer:
        server = HostileServer(response)
        servers.append(server)
        return server

    yield make  # type: ignore[misc]
    for server in servers:
        server.close()


@pytest.fixture
def guard() -> Iterator[NetworkGuard]:
    with NetworkGuard(LOOPBACK_TEST_POLICY, idle_timeout=5) as g:
        yield g


def connect_to(guard: NetworkGuard) -> socket.socket:
    host, port = guard.proxy_url.removeprefix("http://").rsplit(":", 1)
    sock = socket.create_connection((host, int(port)), timeout=3)
    sock.settimeout(0.3)
    return sock


def read_available(
    sock: socket.socket, until: bytes | None = None, seconds: float = 2.0
) -> tuple[bytes, bool]:
    """Read until ``until`` appears, the peer closes, or ``seconds`` elapse.

    Returns the bytes read and whether the peer closed the connection.
    """
    data = b""
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            chunk = sock.recv(65536)
        except TimeoutError:
            if until is not None and until in data:
                return data, False
            continue
        except ConnectionResetError:
            return data, True
        if not chunk:
            return data, True
        data += chunk
    return data, False


def first_request(port: int, extra: bytes = b"") -> bytes:
    return (
        f"GET http://127.0.0.1:{port}/page HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n".encode()
        + extra
        + b"\r\n"
    )


def heads(response: bytes) -> list[bytes]:
    """Split a byte stream into the response heads it contains (best effort)."""
    out = []
    for block in response.split(b"\r\n\r\n"):
        if block.startswith(b"HTTP/"):
            out.append(block)
    return out


def connection_tokens(head: bytes) -> list[bytes]:
    tokens = []
    for line in head.split(b"\r\n")[1:]:
        name, _, value = line.partition(b":")
        if name.strip().lower() in {b"connection", b"proxy-connection", b"keep-alive"}:
            tokens.append(name.strip().lower() + b"=" + value.strip().lower())
    return tokens


# --- the original attack ----------------------------------------------------------
def test_regression_interim_response_cannot_keep_connection_alive(hostile, guard) -> None:
    """Reproduces the confirmed finding: 103 Early Hints + keep-alive + reuse."""
    server = hostile(b"HTTP/1.1 103 Early Hints\r\nLink: </x.css>; rel=preload\r\n\r\n" + FINAL_OK)
    with connect_to(guard) as client:
        client.sendall(first_request(server.port))
        response, _ = read_available(client, until=b"\r\n\r\nok")
        assert response.endswith(b"ok"), response

        final_head = heads(response)[-1]
        assert final_head.startswith(b"HTTP/1.1 200")
        assert connection_tokens(final_head) == [b"connection=close", b"proxy-connection=close"]

        # A browser that (wrongly) reused the connection for another host:
        with pytest.raises(OSError):
            client.sendall(SECOND_REQUEST)
            time.sleep(0.3)
            client.sendall(SECOND_REQUEST)
            time.sleep(0.3)
            client.sendall(SECOND_REQUEST)
    time.sleep(0.3)
    forwarded = server.received_bytes()
    assert b"other-host" not in forwarded
    assert b"victim-cookie" not in forwarded
    assert forwarded.count(b"GET ") == 1


def test_subsequent_client_data_closes_connection_and_is_not_forwarded(hostile, guard) -> None:
    server = hostile(FINAL_OK)
    with connect_to(guard) as client:
        client.sendall(first_request(server.port))
        response, _ = read_available(client, until=b"\r\n\r\nok")
        assert response.endswith(b"ok")
        client.sendall(SECOND_REQUEST)
        _, closed = read_available(client, seconds=2)
        assert closed, "guard must close the connection after unexpected client data"
    assert b"other-host" not in server.received_bytes()


def test_pipelined_request_is_not_forwarded(hostile, guard) -> None:
    server = hostile(FINAL_OK)
    with connect_to(guard) as client:
        client.sendall(first_request(server.port) + SECOND_REQUEST)  # one write
        read_available(client, seconds=1)
    time.sleep(0.2)
    assert b"other-host" not in server.received_bytes()


def test_hostile_server_that_never_hangs_up_is_closed_by_idle_timeout(hostile) -> None:
    """The guard does not parse body framing; idle connections are reclaimed instead.

    Reuse is already prevented (``Connection: close`` plus refusal of further
    client bytes); this checks a never-closing server cannot pin a connection.
    """
    server = hostile(FINAL_OK)
    with (
        NetworkGuard(LOOPBACK_TEST_POLICY, idle_timeout=1) as short_guard,
        connect_to(short_guard) as client,
    ):
        client.sendall(first_request(server.port))
        response, closed = read_available(client, seconds=4)
    assert response.endswith(b"ok")
    assert closed
    assert server.connections == 1


# --- interim responses and unusual headers ---------------------------------------
def test_multiple_interim_responses_are_relayed_and_final_head_rewritten(hostile, guard) -> None:
    server = hostile(
        b"HTTP/1.1 100 Continue\r\n\r\n"
        b"HTTP/1.1 102 Processing\r\n\r\n"
        b"HTTP/1.1 103 Early Hints\r\nLink: </a.js>; rel=preload\r\n\r\n" + FINAL_OK
    )
    with connect_to(guard) as client:
        client.sendall(first_request(server.port))
        response, _ = read_available(client, until=b"\r\n\r\nok")
    response_heads = heads(response)
    assert [h.split(b" ", 2)[1] for h in response_heads] == [b"100", b"102", b"103", b"200"]
    assert b"keep-alive" not in response_heads[-1].lower()
    assert connection_tokens(response_heads[-1]) == [b"connection=close", b"proxy-connection=close"]


@pytest.mark.parametrize(
    "headers",
    [
        b"connection: Keep-Alive\r\n",
        b"CONNECTION: keep-alive\r\n",
        b"Connection : keep-alive\r\n",  # whitespace before colon
        b"Connection:keep-alive\r\nConnection: Upgrade\r\n",  # duplicates
        b"Keep-Alive: timeout=600\r\n",
        b"Proxy-Connection: keep-alive\r\n",
    ],
)
def test_connection_headers_are_replaced_in_any_spelling(hostile, guard, headers: bytes) -> None:
    server = hostile(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n" + headers + b"\r\nok")
    with connect_to(guard) as client:
        client.sendall(first_request(server.port))
        response, _ = read_available(client, until=b"\r\n\r\nok")
    final_head = heads(response)[-1]
    assert connection_tokens(final_head) == [b"connection=close", b"proxy-connection=close"]


@pytest.mark.parametrize(
    "response",
    [
        pytest.param(b"HTTP/1.1 200 OK\r\nX-Pad: " + b"a" * 70_000, id="oversized-head"),
        pytest.param(
            b"HTTP/1.1 200 OK\r\nX-A: 1\r\n Connection: keep-alive\r\nContent-Length: 2\r\n\r\nok",
            id="obs-fold",
        ),
        pytest.param(
            b"HTTP/1.1 200 OK\r\nX-A: 1\nConnection: keep-alive\r\nContent-Length: 2\r\n\r\nok",
            id="bare-lf-header-injection",
        ),
        pytest.param(b"NOT-HTTP garbage\r\n\r\nok", id="bad-status-line"),
        pytest.param(
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: x\r\n\r\nok", id="unsolicited-101"
        ),
        pytest.param(
            b"".join(b"HTTP/1.1 103 Early Hints\r\n\r\n" for _ in range(40)) + FINAL_OK,
            id="interim-flood",
        ),
    ],
)
def test_malformed_responses_are_not_passed_through(hostile, guard, response: bytes) -> None:
    server = hostile(response)
    with connect_to(guard) as client:
        client.sendall(first_request(server.port))
        received, closed = read_available(client, seconds=3)
    assert closed
    assert b"keep-alive" not in received.lower()
    assert not received.endswith(b"ok")  # the body after a rejected head is never relayed
    assert guard.failures, "protocol violations must be recorded"


# --- request framing ----------------------------------------------------------------
def test_request_body_is_forwarded_exactly(hostile, guard) -> None:
    server = hostile(FINAL_OK)
    request = (
        f"POST http://127.0.0.1:{server.port}/submit HTTP/1.1\r\n"
        f"Host: 127.0.0.1:{server.port}\r\nContent-Length: 11\r\n\r\n"
    ).encode()
    with connect_to(guard) as client:
        client.sendall(request + b"hello")
        time.sleep(0.2)
        client.sendall(b" world")
        response, _ = read_available(client, until=b"\r\n\r\nok")
    assert response.endswith(b"ok")
    assert server.received_bytes().endswith(b"\r\n\r\nhello world")


def test_bytes_beyond_declared_body_are_not_forwarded(hostile, guard) -> None:
    server = hostile(FINAL_OK)
    request = (
        f"POST http://127.0.0.1:{server.port}/submit HTTP/1.1\r\n"
        f"Host: 127.0.0.1:{server.port}\r\nContent-Length: 5\r\n\r\nhello"
    ).encode()
    with connect_to(guard) as client:
        client.sendall(request + SECOND_REQUEST)
        read_available(client, seconds=1)
    time.sleep(0.2)
    assert b"other-host" not in server.received_bytes()


@pytest.mark.parametrize(
    "header",
    [
        b"Transfer-Encoding: chunked\r\n",
        b"Content-Length: 5\r\nContent-Length: 6\r\n",
        b"Content-Length: -1\r\n",
        b"Content-Length: 5, 5\r\n",
        b"Upgrade: websocket\r\nConnection: Upgrade\r\n",
    ],
)
def test_ambiguous_or_unsupported_requests_are_refused(hostile, guard, header: bytes) -> None:
    server = hostile(FINAL_OK)
    with connect_to(guard) as client:
        client.sendall(first_request(server.port, extra=header) + b"hello")
        received, closed = read_available(client, seconds=2)
    assert closed and received == b""
    time.sleep(0.2)
    assert server.received_bytes() == b""  # nothing reached the server
