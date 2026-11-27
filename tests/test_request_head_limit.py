"""CC-06: the request-head size limit must hold however the bytes are split.

Original finding (v0.1.0 pre-release review): ``_read_head`` checked the buffer size only
while the ``\\r\\n\\r\\n`` terminator had not arrived. A ~65 KB head whose terminator
arrived in the same read was forwarded.

Required behaviour: the request head, counted as the request line, headers and the
terminating ``\\r\\n\\r\\n``, may be at most ``MAX_HEAD_BYTES``. Body bytes after the
terminator do not count. A longer head is refused, nothing is forwarded upstream, and the
connection is closed without any HTTP response.
"""

# ruff: noqa: F811 - pytest fixtures imported from test_http_exchange are injected by name.
from __future__ import annotations

import socket
import threading
import time

import pytest

from creepy_crawley.network_guard import MAX_HEAD_BYTES, ProtocolViolation, _read_head
from tests.test_http_exchange import (  # noqa: F401 - shared helpers and pytest fixtures
    FINAL_OK,
    connect_to,
    guard,
    hostile,
    read_available,
)

TERMINATOR = b"\r\n\r\n"


def request_head(port: int, total: int) -> bytes:
    """A request head of exactly ``total`` bytes, terminator included."""
    base = f"GET http://127.0.0.1:{port}/ HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Pad: ".encode()
    pad = total - len(base) - len(TERMINATOR)
    assert pad > 0
    head = base + b"a" * pad + TERMINATOR
    assert len(head) == total
    return head


# --- _read_head directly, over a real socket pair ---------------------------------
def read_head_from(chunks: list[bytes]) -> tuple[bytes, bytes]:
    """Feed ``chunks`` to ``_read_head`` from a writer thread (never blocks on full buffers)."""
    server, client = socket.socketpair()
    server.settimeout(5)
    client.settimeout(5)

    def write() -> None:
        try:
            for chunk in chunks:
                client.sendall(chunk)
                time.sleep(0.02)
            client.shutdown(socket.SHUT_WR)
        except OSError:
            pass  # reader stopped early (expected when the head is refused)

    writer = threading.Thread(target=write, daemon=True)
    writer.start()
    try:
        return _read_head(server)
    finally:
        server.close()
        writer.join(timeout=5)
        client.close()


def test_head_exactly_at_limit_is_accepted() -> None:
    head = request_head(80, MAX_HEAD_BYTES)
    parsed, rest = read_head_from([head])
    assert parsed + TERMINATOR == head
    assert rest == b""


def test_regression_oversized_head_with_terminator_in_same_read_is_refused() -> None:
    """Reproduces CC-06: the whole oversized head, terminator included, in one write."""
    with pytest.raises(ProtocolViolation) as info:
        read_head_from([request_head(80, MAX_HEAD_BYTES + 1)])
    assert info.value.reason == "request_head_too_large"


def test_oversized_head_split_across_reads_is_refused() -> None:
    head = request_head(80, MAX_HEAD_BYTES + 1000)
    chunks = [head[i : i + 4096] for i in range(0, len(head), 4096)]
    with pytest.raises(ProtocolViolation) as info:
        read_head_from(chunks)
    assert info.value.reason == "request_head_too_large"


def test_oversized_head_without_terminator_is_refused_without_unbounded_buffering() -> None:
    with pytest.raises(ProtocolViolation) as info:
        read_head_from([b"GET http://127.0.0.1/ HTTP/1.1\r\nX-Pad: " + b"a" * (4 * MAX_HEAD_BYTES)])
    assert info.value.reason == "request_head_too_large"


def test_body_bytes_after_terminator_do_not_count_towards_the_limit() -> None:
    """A small head followed, in the same write, by a body far larger than the limit.

    Head + body is well over ``MAX_HEAD_BYTES``, so an implementation that counted body
    bytes as header bytes would refuse this request. ``_read_head`` must accept the head,
    return the body bytes it already read as ``rest``, and leave every remaining body byte
    unread in the socket, so ``rest`` + the unread bytes is exactly the whole body.
    """
    head = b"POST http://127.0.0.1/ HTTP/1.1\r\nContent-Length: 80000\r\n\r\n"
    body = bytes(range(256)) * 312 + b"END-OF-BODY"  # 79,883 bytes, recognisable content
    assert len(head) < MAX_HEAD_BYTES < len(head) + len(body)

    server, client = socket.socketpair()
    server.settimeout(5)
    writer = threading.Thread(
        target=lambda: (client.sendall(head + body), client.shutdown(socket.SHUT_WR))
    )
    writer.start()
    try:
        parsed, rest = _read_head(server)
        unread = b""
        while chunk := server.recv(65536):
            unread += chunk
    finally:
        writer.join(timeout=5)
        server.close()
        client.close()

    assert parsed + TERMINATOR == head  # the head was accepted, not refused
    assert len(rest) > 0  # body bytes really did arrive with the head
    assert rest + unread == body  # nothing lost, duplicated or counted as header


def test_small_head_with_body_in_same_read() -> None:
    head = b"POST http://127.0.0.1/ HTTP/1.1\r\nContent-Length: 5\r\n\r\n"
    parsed, rest = read_head_from([head + b"hello"])
    assert parsed + TERMINATOR == head
    assert rest == b"hello"


# --- through the proxy: nothing rejected is ever forwarded upstream ----------------
@pytest.mark.parametrize(
    "split",
    [pytest.param(False, id="terminator-in-same-read"), pytest.param(True, id="split-reads")],
)
@pytest.mark.parametrize("excess", [1, 5000])
def test_oversized_head_is_not_forwarded(hostile, guard, split: bool, excess: int) -> None:
    server = hostile(FINAL_OK)
    head = request_head(server.port, MAX_HEAD_BYTES + excess)
    with connect_to(guard) as client:
        if split:
            for i in range(0, len(head), 8192):
                client.sendall(head[i : i + 8192])
                time.sleep(0.01)
        else:
            client.sendall(head)
        received, closed = read_available(client, seconds=3)
    assert closed
    assert received == b""  # no synthetic 431 or other HTTP response
    time.sleep(0.2)
    assert server.received_bytes() == b""
    assert [(f.target, f.message) for f in guard.failures] == [
        (f"127.0.0.1:{server.port}", "protocol_violation: request_head_too_large")
    ]


def test_head_at_limit_is_forwarded(hostile, guard) -> None:
    server = hostile(FINAL_OK)
    head = request_head(server.port, MAX_HEAD_BYTES)
    with connect_to(guard) as client:
        client.sendall(head)
        response, _ = read_available(client, until=b"\r\n\r\nok")
    assert response.endswith(b"ok")
    assert b"X-Pad: aaaa" in server.received_bytes()
    assert guard.failures == []


def test_small_head_and_body_in_same_read_are_forwarded_exactly(hostile, guard) -> None:
    server = hostile(FINAL_OK)
    request = (
        f"POST http://127.0.0.1:{server.port}/submit HTTP/1.1\r\n"
        f"Host: 127.0.0.1:{server.port}\r\nContent-Length: 11\r\n\r\nhello world"
    ).encode()
    with connect_to(guard) as client:
        client.sendall(request)
        response, _ = read_available(client, until=b"\r\n\r\nok")
    assert response.endswith(b"ok")
    assert server.received_bytes().endswith(b"\r\n\r\nhello world")


def test_small_head_with_body_larger_than_limit_is_forwarded_exactly(hostile, guard) -> None:
    """End to end: a body bigger than MAX_HEAD_BYTES must not be counted as header bytes."""
    server = hostile(FINAL_OK)
    body = b"x" * (MAX_HEAD_BYTES + 20_000) + b"END-OF-BODY"
    request = (
        f"POST http://127.0.0.1:{server.port}/upload HTTP/1.1\r\n"
        f"Host: 127.0.0.1:{server.port}\r\nContent-Length: {len(body)}\r\n\r\n"
    ).encode()
    with connect_to(guard) as client:
        client.sendall(request + body)
        response, _ = read_available(client, until=b"\r\n\r\nok", seconds=5)
    assert response.endswith(b"ok")
    assert server.received_bytes().endswith(b"\r\n\r\n" + body)
    assert guard.failures == []
