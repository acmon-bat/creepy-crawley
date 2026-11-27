"""Browser-level validation of the network safety boundaries.

Each test drives real headless Chromium through the network guard. Where a test
could pass vacuously (for example "no UDP was seen"), it first runs a control
that proves the measured behaviour is observable in this environment.
"""

from __future__ import annotations

import socket
import threading
from http.server import ThreadingHTTPServer

import pytest
from playwright.sync_api import sync_playwright

from creepy_crawley import crawler
from creepy_crawley.crawler import crawl
from creepy_crawley.models import Outcome
from creepy_crawley.network_guard import NetworkGuard
from tests.conftest import LOOPBACK_TEST_POLICY, FixtureHandler, LocalServer

pytestmark = pytest.mark.usefixtures("browser_ready")


def blocked(visit) -> dict[str, str]:  # noqa: ANN001
    return {b.target: b.reason for b in visit.blocked_requests}


def closed_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


# --- DNS: resolution happens in the guard, and answers are pinned -----------------
def test_hostnames_reach_the_guard_unresolved(local_server: LocalServer, test_config) -> None:
    """Chromium must not resolve names itself: the guard's resolver is the only one.

    ``fixture.test`` does not exist in public DNS. The page can only load if
    Chromium hands the hostname to the proxy and the guard resolves it.
    """
    calls: list[str] = []

    def resolver(host: str) -> list[str]:
        calls.append(host)
        return ["127.0.0.1"]

    url = f"http://fixture.test:{local_server.port}/basic.html"
    visit = crawl(url, test_config, resolver=resolver).visit
    assert visit.outcome is Outcome.SUCCESS, visit.error
    assert visit.title == "Creepy Crawley Test Page"
    assert visit.final_url == url
    # Once for pre-launch validation, then again inside the guard at connect time.
    assert calls.count("fixture.test") >= 2


def test_dns_rebinding_after_validation_is_blocked(local_server: LocalServer, test_config) -> None:
    """A name that passes validation, then resolves to a private address, is refused."""
    answers = iter(["127.0.0.1"])

    def rebinding_resolver(host: str) -> list[str]:
        return [next(answers, "10.0.0.1")]  # first answer allowed, later ones private

    url = f"http://rebind.test:{local_server.port}/basic.html"
    visit = crawl(url, test_config, resolver=rebinding_resolver).visit
    assert visit.outcome is Outcome.BLOCKED
    assert blocked(visit) == {f"rebind.test:{local_server.port}": "private_address"}
    assert visit.title is None and visit.http_status is None


# --- address encodings in redirects ----------------------------------------------
@pytest.mark.parametrize(
    "path, target, reason",
    [
        ("redirect-ipv6-ula", "[fd00::1]:80", "private_address"),
        ("redirect-ipv6-link-local", "[fe80::1]:80", "link_local_address"),
        ("redirect-ipv4-mapped", "[::ffff:a00:1]:80", "private_address"),
        ("redirect-decimal-ip", "10.0.0.1:80", "private_address"),
    ],
)
def test_redirects_to_encoded_non_public_addresses_are_blocked(
    local_server: LocalServer, test_config, path: str, target: str, reason: str
) -> None:
    visit = crawl(local_server.url(path), test_config).visit
    assert visit.outcome is Outcome.BLOCKED, visit
    assert blocked(visit).get(target) == reason, blocked(visit)


def _ipv6_loopback_available() -> bool:
    try:
        with socket.socket(socket.AF_INET6) as sock:
            sock.bind(("::1", 0))
        return True
    except OSError:
        return False


@pytest.mark.skipif(not _ipv6_loopback_available(), reason="IPv6 loopback not available here")
def test_ipv6_destination_is_proxied_and_loads(test_config) -> None:
    class V6Server(ThreadingHTTPServer):
        address_family = socket.AF_INET6

    server = V6Server(("::1", 0), FixtureHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        url = f"http://[::1]:{server.server_address[1]}/basic.html"
        visit = crawl(url, test_config).visit
    finally:
        server.shutdown()
        server.server_close()
    assert visit.outcome is Outcome.SUCCESS, visit.error
    assert visit.title == "Creepy Crawley Test Page"


# --- failures are never recorded as successful visits ----------------------------
def test_https_connect_failure_is_a_navigation_error(test_config) -> None:
    port = closed_port()
    visit = crawl(f"https://127.0.0.1:{port}/", test_config).visit
    assert visit.outcome is Outcome.NAVIGATION_ERROR
    assert visit.error is not None and visit.error.type == "connection_failed"
    assert visit.http_status is None and visit.title is None


def test_response_rejected_by_guard_is_not_a_success(
    local_server: LocalServer, test_config
) -> None:
    visit = crawl(local_server.url("malformed-response"), test_config).visit
    assert visit.outcome is Outcome.NAVIGATION_ERROR
    assert visit.error is not None and visit.error.type == "connection_failed"
    assert "protocol_violation: invalid_header_characters" in visit.error.message
    assert visit.title is None and visit.http_status is None


# --- UDP paths: WebRTC and WebTransport (QUIC) -------------------------------------
STUN_SCRIPT = """
const pc = new RTCPeerConnection({iceServers: [{urls: "stun:127.0.0.1:%d"}]});
pc.createDataChannel("probe");
pc.createOffer().then((offer) => pc.setLocalDescription(offer));
"""
WEBTRANSPORT_SCRIPT = """
try { new WebTransport("https://127.0.0.1:%d/").ready.catch(() => {}); } catch (e) {}
"""


def _udp_datagrams_sent(
    local_server: LocalServer, script: str, *, proxied: bool, args: list[str]
) -> int:
    """Run ``script`` (with a local UDP port) in a secure-context page; count datagrams."""
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.bind(("127.0.0.1", 0))
    udp.settimeout(0.1)
    received: list[bytes] = []
    stop = threading.Event()

    def listen() -> None:
        while not stop.is_set():
            try:
                received.append(udp.recvfrom(4096)[0])
            except TimeoutError:
                continue
            except OSError:
                return

    thread = threading.Thread(target=listen, daemon=True)
    thread.start()
    try:
        with NetworkGuard(LOOPBACK_TEST_POLICY) as guard, sync_playwright() as playwright:
            launch: dict = {"args": args}
            if proxied:
                launch["proxy"] = {"server": guard.proxy_url, "bypass": "<-loopback>"}
            browser = playwright.chromium.launch(**launch)
            try:
                page = browser.new_page()
                page.goto(local_server.url("basic.html"))  # http://127.0.0.1 is a secure context
                page.evaluate(script % udp.getsockname()[1])
                page.wait_for_timeout(3000)
            finally:
                browser.close()
    finally:
        stop.set()
        thread.join(timeout=2)
        udp.close()
    return len(received)


def test_webrtc_does_not_send_udp_outside_the_proxy(local_server: LocalServer) -> None:
    # Control: proxied but WITHOUT the WebRTC policy flag, WebRTC sends UDP directly.
    control = _udp_datagrams_sent(local_server, STUN_SCRIPT, proxied=True, args=[])
    if control == 0:
        pytest.skip("control run sent no UDP; WebRTC behaviour cannot be validated here")
    crawler_args = list(crawler._CHROMIUM_ARGS)
    assert _udp_datagrams_sent(local_server, STUN_SCRIPT, proxied=True, args=crawler_args) == 0


def test_webtransport_does_not_send_quic_outside_the_proxy(local_server: LocalServer) -> None:
    # Control: without the crawler's proxy configuration, WebTransport sends QUIC (UDP).
    control = _udp_datagrams_sent(local_server, WEBTRANSPORT_SCRIPT, proxied=False, args=[])
    if control == 0:
        pytest.skip("control run sent no UDP; WebTransport behaviour cannot be validated here")
    crawler_args = list(crawler._CHROMIUM_ARGS)
    sent = _udp_datagrams_sent(local_server, WEBTRANSPORT_SCRIPT, proxied=True, args=crawler_args)
    assert sent == 0


def test_crawler_launches_chromium_with_webrtc_restriction() -> None:
    assert "--force-webrtc-ip-handling-policy=disable_non_proxied_udp" in crawler._CHROMIUM_ARGS
