"""Tests for the egress-filtering proxy, driven with raw sockets (no browser)."""

from __future__ import annotations

import socket

import pytest

from creepy_crawley.network_guard import NetworkGuard, format_target
from creepy_crawley.safety import DEFAULT_POLICY
from tests.conftest import LOOPBACK_TEST_POLICY, LocalServer


def proxy_address(guard: NetworkGuard) -> tuple[str, int]:
    host, port = guard.proxy_url.removeprefix("http://").rsplit(":", 1)
    return host, int(port)


def exchange(guard: NetworkGuard, payload: bytes, then: bytes | None = None) -> tuple[bytes, bytes]:
    """Send ``payload`` to the proxy; optionally send ``then`` after the first reply."""
    with socket.create_connection(proxy_address(guard), timeout=5) as sock:
        sock.sendall(payload)
        first = sock.recv(65536)
        rest = b""
        if then is not None and first:
            sock.sendall(then)
        while True:
            try:
                chunk = sock.recv(65536)
            except (TimeoutError, ConnectionResetError):
                break
            if not chunk:
                break
            rest += chunk
        return first, rest


def http_get(target_url: str, host_header: str) -> bytes:
    return (
        f"GET {target_url} HTTP/1.1\r\nHost: {host_header}\r\n"
        "Proxy-Connection: keep-alive\r\nUser-Agent: test\r\n\r\n"
    ).encode()


def test_format_target() -> None:
    assert format_target("Example.COM", 443) == "example.com:443"
    assert format_target("::1", 80) == "[::1]:80"


def test_lifecycle() -> None:
    guard = NetworkGuard()
    with pytest.raises(RuntimeError):
        _ = guard.proxy_url
    with guard:
        assert guard.proxy_url.startswith("http://127.0.0.1:")
        with pytest.raises(RuntimeError):
            guard.start()
    guard.stop()  # idempotent


def test_plain_http_is_forwarded_with_connection_close(local_server: LocalServer) -> None:
    with NetworkGuard(LOOPBACK_TEST_POLICY) as guard:
        first, rest = exchange(
            guard, http_get(local_server.url("basic.html"), f"127.0.0.1:{local_server.port}")
        )
    response = first + rest
    head = response.split(b"\r\n\r\n", 1)[0].lower()
    assert response.startswith(b"HTTP/1.0 200") or response.startswith(b"HTTP/1.1 200")
    assert b"connection: close" in head
    assert b"Creepy Crawley Test Page" in response
    assert guard.blocked == []


def test_plain_http_to_blocked_destination_is_closed_without_response() -> None:
    with NetworkGuard(DEFAULT_POLICY) as guard:
        first, rest = exchange(guard, http_get("http://10.0.0.1/secret", "10.0.0.1"))
        blocked = guard.blocked
    assert first == b"" and rest == b""
    assert [(b.target, b.reason, b.method) for b in blocked] == [
        ("10.0.0.1:80", "private_address", "GET")
    ]


def test_default_policy_blocks_loopback_through_proxy(local_server: LocalServer) -> None:
    with NetworkGuard(DEFAULT_POLICY) as guard:
        first, _ = exchange(guard, http_get(local_server.url("basic.html"), "127.0.0.1"))
        blocked = guard.blocked
    assert first == b""
    assert blocked[0].reason == "loopback_address"


def test_connect_to_blocked_destination_returns_403() -> None:
    with NetworkGuard(DEFAULT_POLICY) as guard:
        first, _ = exchange(guard, b"CONNECT 169.254.169.254:443 HTTP/1.1\r\nHost: x\r\n\r\n")
        blocked = guard.blocked
    assert first.startswith(b"HTTP/1.1 403")
    assert [(b.target, b.reason, b.method) for b in blocked] == [
        ("169.254.169.254:443", "link_local_address", "CONNECT")
    ]


def test_connect_checks_dns_answers() -> None:
    guard = NetworkGuard(DEFAULT_POLICY, resolver=lambda host: ["10.20.30.40"])
    with guard:
        first, _ = exchange(guard, b"CONNECT rebind.example:443 HTTP/1.1\r\nHost: x\r\n\r\n")
    assert first.startswith(b"HTTP/1.1 403")
    assert guard.blocked[0].target == "rebind.example:443"
    assert guard.blocked[0].reason == "private_address"


def test_connect_tunnels_to_the_checked_address(local_server: LocalServer) -> None:
    """The proxy connects to the address it validated, not a fresh DNS answer."""
    calls: list[str] = []

    def resolver(host: str) -> list[str]:
        calls.append(host)
        return ["127.0.0.1"]

    with NetworkGuard(LOOPBACK_TEST_POLICY, resolver=resolver) as guard:
        first, rest = exchange(
            guard,
            f"CONNECT pinned.test:{local_server.port} HTTP/1.1\r\nHost: x\r\n\r\n".encode(),
            then=b"GET /basic.html HTTP/1.1\r\nHost: pinned.test\r\nConnection: close\r\n\r\n",
        )
    assert first.startswith(b"HTTP/1.1 200 Connection Established")
    assert b"Creepy Crawley Test Page" in rest
    assert calls == ["pinned.test"]


# CC-05: the guard must never answer a plain-HTTP request with an HTTP response of its
# own (previously 400/431), because the browser would show it as the site's page.
# Rejected requests are closed without a response and recorded as guard failures.
@pytest.mark.parametrize(
    "request_bytes, target",
    [
        pytest.param(b"NONSENSE\r\n\r\n", "unknown", id="unparseable-request-line"),
        pytest.param(
            b"GET http://example.com/ HTTP/1.1\r\nBroken header line\r\n\r\n",
            "example.com:80",
            id="malformed-header",
        ),
        pytest.param(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n", "unknown", id="origin-form"),
        pytest.param(b"GET ftp://example.com/ HTTP/1.1\r\n\r\n", "unknown", id="non-http-target"),
    ],
)
def test_rejected_requests_are_closed_without_a_synthetic_response(
    request_bytes: bytes, target: str
) -> None:
    with NetworkGuard(DEFAULT_POLICY, resolver=lambda host: ["93.184.215.14"]) as guard:
        first, rest = exchange(guard, request_bytes)
        failures = guard.failures
    assert first == b"" and rest == b""  # no HTTP 400 (or any other) response
    assert len(failures) == 1
    assert failures[0].target == target
    assert failures[0].message.startswith("protocol_violation: ")
    assert guard.blocked == []


def test_upstream_connection_failure_is_recorded_not_fabricated() -> None:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]  # nothing listens after the block exits
    with NetworkGuard(LOOPBACK_TEST_POLICY, connect_timeout=2) as guard:
        first, rest = exchange(guard, http_get(f"http://127.0.0.1:{port}/", "127.0.0.1"))
        failures = guard.failures
    assert first == b"" and rest == b""  # no proxy-generated HTTP response
    assert [f.target for f in failures] == [f"127.0.0.1:{port}"]
    assert guard.blocked == []
