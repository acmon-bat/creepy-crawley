"""A local egress-filtering proxy that enforces :class:`TargetPolicy` on the browser.

Why a proxy rather than Playwright request interception?
    Playwright's ``route()`` only sees the *first* request of a redirect chain:
    Chromium follows HTTP redirects inside its network stack, so a public URL
    that redirects to ``http://10.0.0.1/`` would never reach a route handler.
    Routing also does not cover every WebSocket or service-worker request.

    Routing the browser's supported TCP traffic through this proxy gives a single
    enforcement point (tested for navigations, redirect hops, subresources,
    ``fetch`` and WebSockets). It is an application-level defence, not a substitute
    for operating-system or container-level network isolation.

How it works
    * HTTPS (and WebSockets) arrive as ``CONNECT host:port``. The proxy checks
      the destination, then opens a TCP tunnel. TLS stays end-to-end between
      the browser and the site; the proxy never sees decrypted traffic.
    * Plain HTTP arrives as absolute-form requests (``GET http://host/path``).
      The proxy checks the destination and performs exactly one exchange per
      connection: one request (with an unambiguous ``Content-Length`` body, if
      any) and one final response whose head is rewritten to ``Connection:
      close``. Interim ``1xx`` heads are parsed too. Any further client bytes,
      or a malformed, oversized or ambiguous message, end the connection without
      forwarding anything more. This prevents a hostile server from holding a
      proxy connection open and receiving a later request meant for another host.
    * The guard never answers a plain-HTTP request with an HTTP response of its own:
      a browser would display it as the destination's page. Refused, malformed or
      oversized plain-HTTP requests are closed without a response and recorded in
      ``failures``. Only CONNECT negotiation gets proxy status codes (``403``/``502``),
      which Chromium reports as tunnel errors, never as page content.
    * The proxy resolves each hostname itself, rejects it if *any* resolved
      address is non-public, and connects to the exact address it checked.
      This pins the DNS answer and prevents DNS rebinding between check and
      connect for proxied traffic.

Limitations are documented in ``docs/threat-model.md``.
"""

from __future__ import annotations

import contextlib
import logging
import re
import select
import socket
import socketserver
import threading
from dataclasses import dataclass
from urllib.parse import urlsplit

from creepy_crawley.safety import (
    DEFAULT_POLICY,
    IPAddress,
    Resolver,
    TargetPolicy,
    UnsafeTargetError,
    check_destination,
)

logger = logging.getLogger(__name__)

#: Limit for one request head (request line + headers + the terminating CRLF CRLF), and
#: for all response heads of one exchange combined.
MAX_HEAD_BYTES = 64 * 1024
MAX_INTERIM_RESPONSES = 16
RECV_SIZE = 64 * 1024
_STATUS_LINE = re.compile(rb"HTTP/1\.[01] ([0-9]{3})(?: [^\x00\r\n]*)?")
_HOP_BY_HOP = frozenset(
    {"connection", "keep-alive", "proxy-connection", "proxy-authorization", "proxy-authenticate"}
)


@dataclass(frozen=True)
class BlockedConnection:
    """A connection attempt refused by the guard."""

    target: str  # "host:port" as requested by the browser
    reason: str  # machine-readable reason from safety.UnsafeTargetError
    method: str  # "CONNECT" for tunnels, otherwise the HTTP method


@dataclass(frozen=True)
class ConnectionFailure:
    """An allowed destination the guard could not connect to."""

    target: str
    message: str


class ProtocolViolation(Exception):
    """A plain-HTTP message the guard will not relay (connection is closed).

    ``partial`` holds the start of the offending request, if any, so the destination
    can still be named in diagnostics.
    """

    def __init__(self, reason: str, partial: bytes = b"") -> None:
        super().__init__(reason)
        self.reason = reason
        self.partial = partial


class _ProxyServer(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, guard: NetworkGuard) -> None:
        self.guard = guard
        super().__init__(("127.0.0.1", 0), _ProxyHandler)

    def handle_error(self, request, client_address) -> None:  # noqa: ANN001
        # Connection resets are routine when the browser closes; keep stderr clean.
        logger.debug("Proxy connection error from %s", client_address, exc_info=True)


class _ProxyHandler(socketserver.BaseRequestHandler):
    server: _ProxyServer

    def handle(self) -> None:
        guard = self.server.guard
        client: socket.socket = self.request
        client.settimeout(guard.idle_timeout)
        guard._track(client)
        upstream: socket.socket | None = None
        try:
            # Rejected requests are closed WITHOUT an HTTP response (CC-05): the browser
            # would show a proxy-made response as the destination's page.
            try:
                head, rest = _read_head(client)
            except ProtocolViolation as exc:
                guard._record_failure(
                    _target_hint(exc.partial), f"protocol_violation: {exc.reason}"
                )
                return
            if head is None:
                return
            try:
                request_line, headers = _parse_head(head)
                method, target, version = request_line.split(" ", 2)
            except ValueError:
                guard._record_failure(_target_hint(head), "protocol_violation: malformed_request")
                return

            if method.upper() == "CONNECT":
                try:
                    host, port = _split_host_port(target, default_port=443)
                except ValueError:
                    guard._record_failure("unknown", "protocol_violation: malformed_connect_target")
                    return
                display = format_target(host, port)
                addresses = guard._authorise(host, port, display, "CONNECT")
                if addresses is None:
                    _send_status(client, 403, "Forbidden")
                    return
                upstream = guard._connect(addresses, port, display)
                if upstream is None:
                    _send_status(client, 502, "Bad Gateway")
                    return
                client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                if rest:
                    upstream.sendall(rest)
                guard._relay(client, upstream)
                return

            try:
                parts = urlsplit(target)
                port = parts.port or 80
            except ValueError:
                parts, port = None, 0
            if parts is None or parts.scheme.lower() != "http" or not parts.hostname:
                guard._record_failure(
                    _target_hint(head), "protocol_violation: unsupported_request_target"
                )
                return
            display = format_target(parts.hostname, port)
            addresses = guard._authorise(parts.hostname, port, display, method)
            if addresses is None:
                # Close without a response so the browser reports a network error
                # instead of rendering a proxy-generated page as site content.
                return

            try:
                body_length = _request_body_length(headers)
            except ProtocolViolation as exc:
                guard._record_failure(display, f"protocol_violation: {exc.reason}")
                return
            body, extra = rest[:body_length], rest[body_length:]
            if extra:
                # Pipelined bytes after the first request are never forwarded.
                guard._record_failure(display, "protocol_violation: unexpected_client_data")
                return

            upstream = guard._connect(addresses, port, display)
            if upstream is None:
                # As above: never fabricate an HTTP response the browser would
                # attribute to the site. The failure is recorded by the guard.
                return

            path = parts.path or "/"
            if parts.query:
                path = f"{path}?{parts.query}"
            out = [f"{method} {path} {version}"]
            out += [
                f"{name}: {value}" for name, value in headers if name.lower() not in _HOP_BY_HOP
            ]
            out.append("Connection: close")
            upstream.sendall(("\r\n".join(out) + "\r\n\r\n").encode("latin-1") + body)
            try:
                guard._relay_http_exchange(client, upstream, body_length - len(body))
            except ProtocolViolation as exc:
                guard._record_failure(display, f"protocol_violation: {exc.reason}")
        except (OSError, UnicodeError, ValueError):
            logger.debug("Proxy handler error", exc_info=True)
        finally:
            for sock in (upstream, client):
                if sock is not None:
                    guard._untrack(sock)
                    _close(sock)


class NetworkGuard:
    """Run the filtering proxy for the lifetime of a ``with`` block."""

    def __init__(
        self,
        policy: TargetPolicy = DEFAULT_POLICY,
        resolver: Resolver | None = None,
        connect_timeout: float = 10.0,
        idle_timeout: float = 60.0,
    ) -> None:
        self.policy = policy
        self.resolver = resolver
        self.connect_timeout = connect_timeout
        self.idle_timeout = idle_timeout
        self._blocked: list[BlockedConnection] = []
        self._failures: list[ConnectionFailure] = []
        self._lock = threading.Lock()
        self._sockets: set[socket.socket] = set()
        self._stopping = threading.Event()
        self._server: _ProxyServer | None = None
        self._thread: threading.Thread | None = None

    # -- lifecycle -----------------------------------------------------------
    def start(self) -> None:
        if self._server is not None:
            raise RuntimeError("NetworkGuard already started")
        self._server = _ProxyServer(self)
        self._thread = threading.Thread(
            target=self._server.serve_forever,
            kwargs={"poll_interval": 0.1},
            name="creepy-crawley-network-guard",
            daemon=True,
        )
        self._thread.start()
        logger.debug("Network guard listening on %s", self.proxy_url)

    def stop(self) -> None:
        if self._server is None:
            return
        self._stopping.set()
        self._server.shutdown()
        self._server.server_close()
        with self._lock:
            sockets = list(self._sockets)
            self._sockets.clear()
        for sock in sockets:
            _close(sock)
        if self._thread is not None:
            self._thread.join(timeout=5)
        self._server = None
        self._thread = None

    def __enter__(self) -> NetworkGuard:
        self.start()
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.stop()

    @property
    def proxy_url(self) -> str:
        if self._server is None:
            raise RuntimeError("NetworkGuard is not running")
        host, port = self._server.server_address[:2]
        return f"http://{host}:{port}"

    @property
    def blocked(self) -> list[BlockedConnection]:
        """Connection attempts refused so far (a snapshot copy)."""
        with self._lock:
            return list(self._blocked)

    @property
    def failures(self) -> list[ConnectionFailure]:
        """Allowed destinations that could not be reached (a snapshot copy)."""
        with self._lock:
            return list(self._failures)

    # -- internals used by the handler ---------------------------------------
    def _authorise(
        self, host: str, port: int, display: str, method: str
    ) -> tuple[IPAddress, ...] | None:
        try:
            return check_destination(host, self.policy, self.resolver)
        except UnsafeTargetError as exc:
            blocked = BlockedConnection(target=display, reason=exc.reason, method=method)
            with self._lock:
                self._blocked.append(blocked)
            logger.info("Blocked %s %s (%s)", method, display, exc.reason)
            return None

    def _connect(
        self, addresses: tuple[IPAddress, ...], port: int, display: str
    ) -> socket.socket | None:
        last_error = "no addresses"
        for ip in addresses:
            try:
                sock = socket.create_connection((str(ip), port), timeout=self.connect_timeout)
            except OSError as exc:
                last_error = exc.strerror or exc.__class__.__name__
                logger.debug("Connect to %s:%s failed", ip, port, exc_info=True)
                continue
            sock.settimeout(self.idle_timeout)
            self._track(sock)
            return sock
        self._record_failure(display, last_error)
        return None

    def _record_failure(self, display: str, message: str) -> None:
        with self._lock:
            self._failures.append(ConnectionFailure(target=display, message=message))
        logger.info("Connection to %s ended: %s", display, message)

    def _relay(self, client: socket.socket, upstream: socket.socket) -> None:
        """CONNECT tunnels: copy opaque bytes both ways until either side closes."""
        sockets = [client, upstream]
        while not self._stopping.is_set():
            readable, _, errored = select.select(sockets, [], sockets, self.idle_timeout)
            if errored or not readable:
                return
            for sock in readable:
                data = sock.recv(RECV_SIZE)
                if not data:
                    return
                (upstream if sock is client else client).sendall(data)

    def _relay_http_exchange(
        self, client: socket.socket, upstream: socket.socket, body_remaining: int
    ) -> None:
        """Plain HTTP: relay the rest of one request body and one response.

        Raises :class:`ProtocolViolation` (and stops relaying) if the client
        sends anything beyond the declared body or the response is malformed.
        """
        response = _ResponseFilter()
        sockets = [client, upstream]
        while not self._stopping.is_set():
            readable, _, errored = select.select(sockets, [], sockets, self.idle_timeout)
            if errored or not readable:
                return
            for sock in readable:
                data = sock.recv(RECV_SIZE)
                if sock is client:
                    if not data:
                        return
                    if len(data) > body_remaining:
                        raise ProtocolViolation("unexpected_client_data")
                    upstream.sendall(data)
                    body_remaining -= len(data)
                else:
                    if not data:
                        if not response.final_seen:
                            raise ProtocolViolation("incomplete_response_head")
                        return
                    client.sendall(response.feed(data))

    def _track(self, sock: socket.socket) -> None:
        with self._lock:
            self._sockets.add(sock)

    def _untrack(self, sock: socket.socket) -> None:
        with self._lock:
            self._sockets.discard(sock)


# -- helpers -------------------------------------------------------------------
def format_target(host: str, port: int) -> str:
    """Format a destination as ``host:port`` (IPv6 hosts in brackets)."""
    host = host.lower()
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def _read_head(sock: socket.socket) -> tuple[bytes | None, bytes]:
    """Read one request head; return ``(head, rest)`` or ``(None, b"")`` if the client closed.

    The head is counted as the request line, the headers and the terminating
    ``\r\n\r\n``; it may be at most :data:`MAX_HEAD_BYTES` (CC-06). The limit holds
    however the bytes are split across reads, because each read is capped so the buffer
    can never exceed the limit. ``rest`` holds any bytes after the terminator (the start of
    a body), which do not count towards the limit.

    Raises :class:`ProtocolViolation` (``request_head_too_large``) instead of answering:
    the caller closes the connection without an HTTP response.
    """
    data = bytearray()
    scanned = 0
    while True:
        end = data.find(b"\r\n\r\n", max(0, scanned - 3))
        if end >= 0:
            if end + 4 > MAX_HEAD_BYTES:  # defensive: reads are capped below
                raise ProtocolViolation("request_head_too_large", bytes(data[:4096]))
            return bytes(data[:end]), bytes(data[end + 4 :])
        if len(data) >= MAX_HEAD_BYTES:
            raise ProtocolViolation("request_head_too_large", bytes(data[:4096]))
        scanned = len(data)
        chunk = sock.recv(min(RECV_SIZE, MAX_HEAD_BYTES - len(data)))
        if not chunk:
            return None, b""
        data += chunk


_TARGET_HINT = re.compile(rb"^(?:CONNECT ([^\s]+)|[A-Za-z]+ (http://[^/?#\s]+))", re.IGNORECASE)


def _target_hint(data: bytes) -> str:
    """Best-effort ``host:port`` from the start of a request, for diagnostics only.

    Used when a request is refused before it could be fully parsed. It performs no DNS
    lookup and grants nothing; it only labels the failure record.
    """
    match = _TARGET_HINT.match(data)
    try:
        if match and match.group(1):
            host, port = _split_host_port(match.group(1).decode("latin-1"), default_port=443)
            return format_target(host, port)
        if match and match.group(2):
            parts = urlsplit(match.group(2).decode("latin-1"))
            if parts.hostname:
                return format_target(parts.hostname, parts.port or 80)
    except (ValueError, UnicodeError):
        pass
    return "unknown"


def _parse_head(head: bytes) -> tuple[str, list[tuple[str, str]]]:
    lines = head.decode("latin-1").split("\r\n")
    headers: list[tuple[str, str]] = []
    for line in lines[1:]:
        name, sep, value = line.partition(":")
        if not sep or not name.strip():
            raise ValueError(f"Malformed header line: {line!r}")
        headers.append((name.strip(), value.strip()))
    return lines[0], headers


def _split_host_port(target: str, default_port: int) -> tuple[str, int]:
    parts = urlsplit(f"//{target}")
    if not parts.hostname:
        raise ValueError(f"Invalid CONNECT target {target!r}")
    return parts.hostname, parts.port or default_port


def _request_body_length(headers: list[tuple[str, str]]) -> int:
    """Return the request body length, refusing anything ambiguous or unsupported.

    Chromium does not send chunked or upgrade requests through an HTTP proxy for
    plain HTTP (WebSockets use CONNECT), so refusing them closes untested paths.
    """
    names = [name.lower() for name, _ in headers]
    if "transfer-encoding" in names:
        raise ProtocolViolation("request_transfer_encoding_unsupported")
    if "upgrade" in names:
        raise ProtocolViolation("request_upgrade_unsupported")
    lengths = [value.strip() for name, value in headers if name.lower() == "content-length"]
    if not lengths:
        return 0
    if len(lengths) > 1:
        raise ProtocolViolation("ambiguous_content_length")
    if not (lengths[0].isascii() and lengths[0].isdigit()):
        raise ProtocolViolation("invalid_content_length")
    return int(lengths[0])


class _ResponseFilter:
    """Parse response heads (interim and final) and enforce ``Connection: close``.

    Bytes are released to the browser only after a complete head has been
    parsed and rewritten. After the final (non-1xx) head, the body is passed
    through unchanged; the browser will not reuse the connection afterwards.
    """

    def __init__(self) -> None:
        self.final_seen = False
        self._buffer = b""
        self._head_bytes = 0
        self._interim = 0

    def feed(self, data: bytes) -> bytes:
        if self.final_seen:
            return data
        self._buffer += data
        out = b""
        while not self.final_seen:
            end = self._buffer.find(b"\r\n\r\n")
            if end < 0:
                if self._head_bytes + len(self._buffer) > MAX_HEAD_BYTES:
                    raise ProtocolViolation("response_head_too_large")
                return out
            head, self._buffer = self._buffer[:end], self._buffer[end + 4 :]
            self._head_bytes += end + 4
            if self._head_bytes > MAX_HEAD_BYTES:
                raise ProtocolViolation("response_head_too_large")
            status, lines = _parse_response_head(head)
            if status == 101:
                raise ProtocolViolation("unexpected_switching_protocols")
            if 100 <= status < 200:
                self._interim += 1
                if self._interim > MAX_INTERIM_RESPONSES:
                    raise ProtocolViolation("too_many_interim_responses")
                out += b"\r\n".join(lines) + b"\r\n\r\n"
                continue
            self.final_seen = True
            lines += [b"Connection: close", b"Proxy-Connection: close"]
            out += b"\r\n".join(lines) + b"\r\n\r\n" + self._buffer
            self._buffer = b""
        return out


def _parse_response_head(head: bytes) -> tuple[int, list[bytes]]:
    """Validate a response head; return its status and lines minus hop-by-hop headers."""
    lines = head.split(b"\r\n")
    match = _STATUS_LINE.fullmatch(lines[0])
    if match is None:
        raise ProtocolViolation("invalid_status_line")
    kept = [lines[0]]
    for line in lines[1:]:
        if line[:1] in (b" ", b"\t"):
            raise ProtocolViolation("obsolete_line_folding")
        if any(ch in line for ch in (b"\r", b"\n", b"\x00")):
            # A bare CR/LF could smuggle an extra header past this parser.
            raise ProtocolViolation("invalid_header_characters")
        name, sep, _ = line.partition(b":")
        name = name.strip()
        if not sep or not name:
            raise ProtocolViolation("malformed_header")
        if name.lower().decode("latin-1") in _HOP_BY_HOP:
            continue
        kept.append(line)
    return int(match.group(1)), kept


def _send_status(sock: socket.socket, code: int, text: str) -> None:
    """Send a status line. Only for CONNECT negotiation, never for plain-HTTP requests."""
    with contextlib.suppress(OSError):
        sock.sendall(
            f"HTTP/1.1 {code} {text}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".encode()
        )


def _close(sock: socket.socket) -> None:
    with contextlib.suppress(OSError):
        sock.close()
