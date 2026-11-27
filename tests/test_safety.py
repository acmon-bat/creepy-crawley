"""Unit tests for URL and destination validation (no network, no browser)."""

from __future__ import annotations

import ipaddress

import pytest

from creepy_crawley.safety import (
    DEFAULT_POLICY,
    TargetPolicy,
    UnsafeTargetError,
    check_destination,
    classify_address,
    parse_ip_literal,
    validate_url,
)

PUBLIC_IP = "93.184.215.14"


def resolver_for(*answers: str):
    def resolve(host: str) -> list[str]:
        return list(answers)

    return resolve


def failing_resolver(host: str) -> list[str]:
    raise OSError("Name or service not known")


def reason_for(url: str, **kwargs) -> str:
    with pytest.raises(UnsafeTargetError) as info:
        validate_url(url, **kwargs)
    return info.value.reason


# --- accepted URLs -------------------------------------------------------------
@pytest.mark.parametrize(
    "url, host, port",
    [
        ("https://example.com", "example.com", 443),
        ("http://example.com/path?q=1#frag", "example.com", 80),
        ("https://EXAMPLE.com.:8443/", "example.com", 8443),
        ("  https://example.com/  ", "example.com", 443),
    ],
)
def test_accepts_public_urls(url: str, host: str, port: int) -> None:
    target = validate_url(url, resolver=resolver_for(PUBLIC_IP))
    assert target.host == host
    assert target.port == port
    assert target.addresses == (ipaddress.ip_address(PUBLIC_IP),)


def test_accepts_public_ip_literals() -> None:
    assert validate_url("http://8.8.8.8/").host == "8.8.8.8"

    assert validate_url("https://[2606:4700:4700::1111]/").host == "2606:4700:4700::1111"


def test_idn_hostnames_are_converted_to_ascii() -> None:
    seen: list[str] = []

    def resolve(host: str) -> list[str]:
        seen.append(host)
        return [PUBLIC_IP]

    target = validate_url("https://bücher.example/", resolver=resolve)
    assert target.host == "xn--bcher-kva.example"
    assert seen == ["xn--bcher-kva.example"]


# --- malformed or unsupported input ---------------------------------------------
@pytest.mark.parametrize(
    "url, reason",
    [
        ("", "empty_url"),
        ("   ", "empty_url"),
        ("example.com", "unsupported_scheme"),
        ("ftp://example.com/", "unsupported_scheme"),
        ("file:///etc/passwd", "unsupported_scheme"),
        ("javascript:alert(1)", "unsupported_scheme"),
        ("data:text/html,hi", "unsupported_scheme"),
        ("chrome://settings", "unsupported_scheme"),
        ("http://", "missing_host"),
        ("https://user:pass@example.com/", "embedded_credentials"),
        ("https://user@example.com/", "embedded_credentials"),
        ("https://exa mple.com/", "invalid_characters"),
        ("https://example.com/a\nb", "invalid_characters"),
        ("https://example.com/a\tb", "invalid_characters"),
        ("https://example.com:99999/", "malformed_url"),
        ("https://example.com:0/", "malformed_url"),
        ("https://example.com/" + "a" * 3000, "url_too_long"),
    ],
)
def test_rejects_malformed_urls(url: str, reason: str) -> None:
    assert reason_for(url, resolver=resolver_for(PUBLIC_IP)) == reason


# --- non-public destinations -----------------------------------------------------
@pytest.mark.parametrize(
    "url, reason",
    [
        ("http://localhost/", "loopback_host"),
        ("http://LOCALHOST:8080/", "loopback_host"),
        ("http://app.localhost/", "loopback_host"),
        ("http://127.0.0.1/", "loopback_address"),
        ("http://127.1.2.3/", "loopback_address"),
        ("http://[::1]/", "loopback_address"),
        ("http://0.0.0.0/", "unspecified_address"),
        ("http://[::]/", "unspecified_address"),
        ("http://10.0.0.1/", "private_address"),
        ("http://172.16.5.4/", "private_address"),
        ("http://192.168.1.1/", "private_address"),
        ("http://[fd00::1]/", "private_address"),
        ("http://169.254.169.254/latest/meta-data/", "link_local_address"),
        ("http://[fe80::1]/", "link_local_address"),
        ("http://100.64.0.1/", "non_global_address"),  # carrier-grade NAT
        ("http://192.0.2.1/", "private_address"),  # documentation range
        ("http://240.0.0.1/", "private_address"),  # reserved (Python marks as private)
        ("http://224.0.0.1/", "multicast_address"),
        ("http://[::ffff:127.0.0.1]/", "loopback_address"),  # IPv4-mapped IPv6
        ("http://[::ffff:10.0.0.1]/", "private_address"),
        ("http://[2002:0a00:0001::]/", "private_address"),  # 6to4 wrapping 10.0.0.1
        ("http://[2001:0:4136:e378:8000:63bf:f5ff:fffe]/", "private_address"),  # Teredo, 10.0.0.1
        ("http://[64:ff9b::a00:1]/", "private_address"),  # NAT64 well-known prefix, 10.0.0.1
        ("http://[64:ff9b::7f00:1]/", "loopback_address"),  # NAT64, 127.0.0.1
        ("http://[64:ff9b::a9fe:a9fe]/", "link_local_address"),  # NAT64, 169.254.169.254
        ("http://[::10.0.0.1]/", "reserved_address"),  # deprecated IPv4-compatible form
    ],
)
def test_rejects_non_public_destinations(url: str, reason: str) -> None:
    assert reason_for(url, resolver=resolver_for(PUBLIC_IP)) == reason


@pytest.mark.parametrize(
    "host, expected",
    [
        ("2130706433", "127.0.0.1"),  # decimal
        ("0x7f000001", "127.0.0.1"),  # hex
        ("0x7f.1", "127.0.0.1"),  # mixed
        ("127.1", "127.0.0.1"),  # short form
        ("017700000001", "127.0.0.1"),  # octal
        ("0", "0.0.0.0"),
    ],
)
def test_legacy_numeric_ipv4_forms_are_recognised(host: str, expected: str) -> None:
    assert parse_ip_literal(host) == ipaddress.ip_address(expected)
    with pytest.raises(UnsafeTargetError):
        validate_url(f"http://{host}/", resolver=resolver_for(PUBLIC_IP))


def test_nat64_addresses_fail_closed_even_with_public_embedded_ipv4() -> None:
    """Python classifies 64:ff9b::/96 as reserved, so NAT64 targets are refused.

    This is a deliberate fail-closed limitation: on IPv6-only networks using
    DNS64/NAT64, IPv4-only sites cannot be crawled.
    """
    assert reason_for("http://[64:ff9b::808:808]/") == "reserved_address"  # 8.8.8.8


def test_ordinary_hostnames_are_not_ip_literals() -> None:
    assert parse_ip_literal("example.com") is None
    assert parse_ip_literal("cafe") is None
    assert parse_ip_literal("1password.com") is None


def test_invalid_numeric_host_is_rejected() -> None:
    with pytest.raises(UnsafeTargetError) as info:
        parse_ip_literal("999.999.999.999")
    assert info.value.reason == "invalid_host"


# --- DNS behaviour ---------------------------------------------------------------
def test_rejects_hostname_resolving_to_private_address() -> None:
    assert (
        reason_for("https://intranet.example/", resolver=resolver_for("10.1.2.3"))
        == "private_address"
    )


def test_rejects_if_any_resolved_address_is_private() -> None:
    reason = reason_for("https://mixed.example/", resolver=resolver_for(PUBLIC_IP, "192.168.0.10"))
    assert reason == "private_address"


def test_rejects_hostname_resolving_to_metadata_address() -> None:
    reason = reason_for("https://rebind.example/", resolver=resolver_for("169.254.169.254"))
    assert reason == "link_local_address"


def test_resolution_failure_fails_closed() -> None:
    assert (
        reason_for("https://nxdomain.example/", resolver=failing_resolver)
        == "dns_resolution_failed"
    )


def test_empty_resolution_fails_closed() -> None:
    assert reason_for("https://empty.example/", resolver=resolver_for()) == "dns_resolution_failed"


def test_ipv6_scope_ids_in_answers_are_handled() -> None:
    reason = reason_for("https://scoped.example/", resolver=resolver_for("fe80::1%eth0"))
    assert reason == "link_local_address"


def test_ip_literals_do_not_use_the_resolver() -> None:
    def explode(host: str) -> list[str]:
        raise AssertionError("resolver should not be called for IP literals")

    validate_url("http://8.8.8.8/", resolver=explode)


# --- test-only loopback policy ---------------------------------------------------
def test_loopback_policy_allows_only_loopback() -> None:
    policy = TargetPolicy(allow_loopback=True)
    assert validate_url("http://127.0.0.1:8000/", policy=policy).port == 8000
    assert validate_url("http://localhost/", policy=policy).host == "localhost"
    assert validate_url("http://[::1]/", policy=policy).host == "::1"
    for url in ("http://10.0.0.1/", "http://169.254.169.254/", "http://0.0.0.0/"):
        with pytest.raises(UnsafeTargetError):
            validate_url(url, policy=policy)


def test_default_policy_disallows_loopback() -> None:
    assert DEFAULT_POLICY.allow_loopback is False
    assert classify_address(ipaddress.ip_address("127.0.0.1")) == "loopback_address"


def test_check_destination_returns_addresses() -> None:
    assert check_destination("dns.example", resolver=resolver_for(PUBLIC_IP, "2606:4700::1")) == (
        ipaddress.ip_address(PUBLIC_IP),
        ipaddress.ip_address("2606:4700::1"),
    )
