"""Target validation: decide whether a URL or network destination may be visited.

These checks are used in two places:

* before the browser is launched, to reject unsafe or malformed user input; and
* by :mod:`creepy_crawley.network_guard`, for each browser connection routed
  through it (including redirect hops, subresources and WebSockets).

URL validation alone is *not* a complete SSRF defence. See
``docs/threat-model.md`` for the limitations of this approach.
"""

from __future__ import annotations

import ipaddress
import re
import socket
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from urllib.parse import urlsplit

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address

#: A resolver maps a hostname to the IP address strings it resolves to.
Resolver = Callable[[str], Sequence[str]]

ALLOWED_SCHEMES = frozenset({"http", "https"})
DEFAULT_PORTS = {"http": 80, "https": 443}
MAX_URL_LENGTH = 2048

# NAT64 well-known prefix (RFC 6052): the last 32 bits are an IPv4 address that a
# NAT64 gateway will connect to, so they must be checked like any IPv4 target.
_NAT64_WELL_KNOWN = ipaddress.IPv6Network("64:ff9b::/96")

# Hostnames that always mean "this machine", regardless of DNS.
_LOOPBACK_NAMES = frozenset({"localhost", "localhost.localdomain"})

# Legacy numeric IPv4 notations (e.g. "2130706433", "0x7f.1", "127.1") that
# browsers canonicalise to dotted-quad addresses.
_NUMERIC_HOST = re.compile(r"^(?:0x[0-9a-f]+|[0-9]+)(?:\.(?:0x[0-9a-f]+|[0-9]+)){0,3}$")


class UnsafeTargetError(ValueError):
    """Raised when a URL or destination fails validation.

    ``reason`` is a short machine-readable code; the message is for humans.
    """

    def __init__(self, reason: str, message: str) -> None:
        super().__init__(message)
        self.reason = reason


@dataclass(frozen=True)
class TargetPolicy:
    """Controls which destinations are acceptable.

    The default policy permits only globally routable addresses.

    ``allow_loopback`` exists solely so the automated test suite can visit pages
    served from ``127.0.0.1``. It is intentionally not exposed through the CLI.
    """

    allow_loopback: bool = False


DEFAULT_POLICY = TargetPolicy()


@dataclass(frozen=True)
class ValidatedTarget:
    """A URL that passed validation, with the addresses that were checked."""

    url: str
    scheme: str
    host: str
    port: int
    addresses: tuple[IPAddress, ...]


def system_resolver(host: str) -> list[str]:
    """Resolve ``host`` using the operating system resolver."""
    infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    # Preserve resolver order but drop duplicates.
    return list(dict.fromkeys(str(info[4][0]) for info in infos))


def normalise_host(host: str) -> str:
    """Lower-case a hostname, strip a trailing dot and convert IDNs to ASCII."""
    host = host.strip().rstrip(".").lower()
    if not host:
        raise UnsafeTargetError("missing_host", "URL has no hostname")
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass
    try:
        ascii_host = host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise UnsafeTargetError("invalid_host", f"Invalid hostname {host!r}") from exc
    return ascii_host


def parse_ip_literal(host: str) -> IPAddress | None:
    """Return the IP address a host string denotes, or ``None`` for DNS names.

    Handles standard IPv4/IPv6 literals as well as legacy numeric IPv4 forms
    such as ``2130706433`` or ``0x7f.1`` that browsers treat as IP addresses.
    """
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        pass
    if _NUMERIC_HOST.match(host):
        try:
            return ipaddress.IPv4Address(socket.inet_aton(host))
        except OSError:
            # Looks numeric but is not a valid IPv4 address; browsers reject it.
            raise UnsafeTargetError("invalid_host", f"Invalid numeric host {host!r}") from None
    return None


def classify_address(ip: IPAddress, policy: TargetPolicy = DEFAULT_POLICY) -> str | None:
    """Return a rejection reason for ``ip``, or ``None`` if it is acceptable."""
    if isinstance(ip, ipaddress.IPv6Address):
        # Check IPv4 addresses embedded in IPv6 transition formats.
        if ip.ipv4_mapped is not None:
            return classify_address(ip.ipv4_mapped, policy)
        if ip.sixtofour is not None and (reason := classify_address(ip.sixtofour, policy)):
            return reason
        if ip.teredo is not None and (reason := classify_address(ip.teredo[1], policy)):
            return reason
        if ip in _NAT64_WELL_KNOWN:
            embedded = ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
            if reason := classify_address(embedded, policy):
                return reason
    if ip.is_loopback:
        return None if policy.allow_loopback else "loopback_address"
    if ip.is_unspecified:
        return "unspecified_address"
    if ip.is_link_local:
        return "link_local_address"
    if ip.is_multicast:
        return "multicast_address"
    if ip.is_private:
        return "private_address"
    if ip.is_reserved:
        return "reserved_address"
    if not ip.is_global:
        # Shared address space (100.64.0.0/10), documentation ranges, etc.
        return "non_global_address"
    return None


def check_destination(
    host: str,
    policy: TargetPolicy = DEFAULT_POLICY,
    resolver: Resolver | None = None,
) -> tuple[IPAddress, ...]:
    """Validate a hostname or IP literal and return the acceptable addresses.

    Every address a DNS name resolves to must be acceptable; a single private
    answer causes rejection. Resolution failure is treated as rejection (fail
    closed), because the destination cannot be verified.
    """
    host = normalise_host(host)

    if host in _LOOPBACK_NAMES or host.endswith(".localhost"):
        if not policy.allow_loopback:
            raise UnsafeTargetError("loopback_host", f"Refusing loopback host {host!r}")
        return (ipaddress.ip_address("127.0.0.1"),)

    literal = parse_ip_literal(host)
    if literal is not None:
        candidates: tuple[IPAddress, ...] = (literal,)
    else:
        resolve = resolver or system_resolver
        try:
            answers = resolve(host)
        except (OSError, UnicodeError) as exc:
            raise UnsafeTargetError(
                "dns_resolution_failed", f"Could not resolve {host!r}: {exc}"
            ) from exc
        try:
            candidates = tuple(ipaddress.ip_address(a.split("%", 1)[0]) for a in answers)
        except ValueError as exc:
            raise UnsafeTargetError(
                "dns_resolution_failed", f"Resolver returned an invalid address for {host!r}"
            ) from exc
        if not candidates:
            raise UnsafeTargetError("dns_resolution_failed", f"No addresses found for {host!r}")

    for ip in candidates:
        reason = classify_address(ip, policy)
        if reason is not None:
            raise UnsafeTargetError(reason, f"Refusing {host!r}: resolves to {ip} ({reason})")
    return candidates


def validate_url(
    url: str,
    policy: TargetPolicy = DEFAULT_POLICY,
    resolver: Resolver | None = None,
) -> ValidatedTarget:
    """Validate a user-supplied URL before any browser is launched."""
    if not isinstance(url, str) or not url.strip():
        raise UnsafeTargetError("empty_url", "URL is empty")
    url = url.strip()
    if len(url) > MAX_URL_LENGTH:
        raise UnsafeTargetError("url_too_long", f"URL exceeds {MAX_URL_LENGTH} characters")
    if any(ord(ch) < 0x21 or ord(ch) == 0x7F for ch in url):
        raise UnsafeTargetError(
            "invalid_characters", "URL contains whitespace or control characters"
        )

    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError as exc:
        raise UnsafeTargetError("malformed_url", f"Malformed URL: {exc}") from exc

    scheme = parts.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        raise UnsafeTargetError(
            "unsupported_scheme",
            f"Only http and https URLs are supported (got {scheme or 'none'!r})",
        )
    if parts.username is not None or parts.password is not None:
        raise UnsafeTargetError(
            "embedded_credentials", "URLs containing credentials are not allowed"
        )
    if not parts.hostname:
        raise UnsafeTargetError("missing_host", "URL has no hostname")
    if port == 0:
        raise UnsafeTargetError("malformed_url", "Port 0 is not valid")

    host = normalise_host(parts.hostname)
    addresses = check_destination(host, policy, resolver)
    return ValidatedTarget(
        url=url,
        scheme=scheme,
        host=host,
        port=port or DEFAULT_PORTS[scheme],
        addresses=addresses,
    )
