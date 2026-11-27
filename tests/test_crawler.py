"""Crawler tests.

Integration tests (marked ``browser``) launch real headless Chromium against the
local fixture server only. They are skipped automatically if Chromium cannot
start in the current environment.
"""

from __future__ import annotations

import json
import socket
from dataclasses import replace
from pathlib import Path

import pytest

from creepy_crawley import crawler
from creepy_crawley.crawler import BrowserLaunchError, CrawlConfig, crawl
from creepy_crawley.models import Outcome, Visit
from creepy_crawley.network_guard import NetworkGuard
from creepy_crawley.output import write_result
from creepy_crawley.safety import DEFAULT_POLICY, UnsafeTargetError
from tests.conftest import LocalServer

browser = pytest.mark.usefixtures("browser_ready")


def blocked_targets(visit: Visit) -> dict[str, str]:
    return {b.target: b.reason for b in visit.blocked_requests}


# --- configuration and pre-launch validation (no browser) ------------------------
@pytest.mark.parametrize(
    "kwargs",
    [{"timeout_ms": 0}, {"timeout_ms": -5}, {"timeout_ms": 10**9}, {"wait_until": "forever"}],
)
def test_invalid_config_is_rejected(kwargs: dict) -> None:
    with pytest.raises(ValueError):
        CrawlConfig(**kwargs)


@pytest.mark.parametrize(
    "url",
    ["http://10.0.0.1/", "http://localhost/", "file:///etc/passwd", "http://169.254.169.254/"],
)
def test_unsafe_url_is_rejected_before_browser_launch(monkeypatch, url: str) -> None:
    def must_not_launch():
        raise AssertionError("browser must not be launched for a rejected URL")

    monkeypatch.setattr(crawler, "sync_playwright", must_not_launch)
    monkeypatch.setattr(crawler, "NetworkGuard", lambda *a, **k: must_not_launch())
    with pytest.raises(UnsafeTargetError):
        crawl(url)


def test_launch_failure_raises_browser_launch_error(tmp_path: Path) -> None:
    config = CrawlConfig(executable_path=str(tmp_path / "no-such-chromium"))
    with pytest.raises(BrowserLaunchError, match="Could not launch Chromium"):
        crawl("http://8.8.8.8/", config)


# --- successful navigation ---------------------------------------------------------
@browser
def test_visit_local_page(local_server: LocalServer, test_config: CrawlConfig) -> None:
    result = crawl(local_server.url("basic.html"), test_config)
    visit = result.visit
    assert visit.outcome is Outcome.SUCCESS
    assert visit.requested_url == local_server.url("basic.html")
    assert visit.final_url == local_server.url("basic.html")
    assert visit.title == "Creepy Crawley Test Page"
    assert visit.http_status == 200
    assert visit.started_at.endswith("Z")
    assert visit.navigation_duration_ms >= 0
    assert visit.browser.name == "chromium"
    assert visit.browser.version
    assert visit.browser.headless is True
    assert visit.error is None
    assert visit.blocked_requests == []
    assert result.observations == [] and result.findings == []


@browser
def test_http_error_status_is_still_a_successful_navigation(
    local_server: LocalServer, test_config: CrawlConfig
) -> None:
    visit = crawl(local_server.url("status/404"), test_config).visit
    assert visit.outcome is Outcome.SUCCESS
    assert visit.http_status == 404
    assert visit.title == "Not Found Fixture"


@browser
def test_redirect_chain_records_final_url(
    local_server: LocalServer, test_config: CrawlConfig
) -> None:
    visit = crawl(local_server.url("redirect-chain"), test_config).visit
    assert visit.outcome is Outcome.SUCCESS
    assert visit.requested_url == local_server.url("redirect-chain")
    assert visit.final_url == local_server.url("basic.html")
    assert visit.http_status == 200


@browser
def test_unicode_title_survives_json(
    local_server: LocalServer, test_config: CrawlConfig, tmp_path: Path
) -> None:
    result = crawl(local_server.url("unicode.html"), test_config)
    path = write_result(result, tmp_path)
    assert json.loads(path.read_text(encoding="utf-8"))["visit"]["title"] == "Café ☕ – Ünïcødé"
    assert path.name.startswith(f"127.0.0.1_{local_server.port}_")


# --- failures --------------------------------------------------------------------
@browser
def test_navigation_timeout(local_server: LocalServer, test_config: CrawlConfig) -> None:
    visit = crawl(local_server.url("slow"), replace(test_config, timeout_ms=1000)).visit
    assert visit.outcome is Outcome.TIMEOUT
    assert visit.error is not None and visit.error.type == "timeout"
    assert visit.http_status is None
    assert visit.title is None
    assert 900 <= visit.navigation_duration_ms < 5000


@browser
def test_connection_refused_is_a_navigation_error(test_config: CrawlConfig) -> None:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]  # closed once the block exits: nothing listens
    visit = crawl(f"http://127.0.0.1:{port}/", test_config).visit
    assert visit.outcome is Outcome.NAVIGATION_ERROR
    assert visit.error is not None and visit.error.type == "connection_failed"
    assert f"127.0.0.1:{port}" in visit.error.message
    assert visit.http_status is None  # no fabricated proxy response
    assert visit.final_url is None


# --- network guard enforcement ----------------------------------------------------
@browser
@pytest.mark.parametrize(
    "path, target, reason",
    [
        ("redirect-private", "10.255.255.1:80", "private_address"),
        ("redirect-metadata", "169.254.169.254:80", "link_local_address"),
        ("redirect-private-https", "192.168.1.1:443", "private_address"),
    ],
)
def test_redirect_to_non_public_destination_is_blocked(
    local_server: LocalServer, test_config: CrawlConfig, path: str, target: str, reason: str
) -> None:
    visit = crawl(local_server.url(path), test_config).visit
    assert visit.outcome is Outcome.BLOCKED
    assert visit.error is not None and visit.error.type == "blocked"
    assert blocked_targets(visit)[target] == reason
    assert visit.title is None


@browser
def test_private_subresources_are_blocked(
    local_server: LocalServer, test_config: CrawlConfig
) -> None:
    result = crawl(
        local_server.url("subresource-private.html"), replace(test_config, wait_until="networkidle")
    )
    assert result.visit.outcome is Outcome.SUCCESS  # the page itself loaded
    targets = blocked_targets(result.visit)
    assert targets["10.255.255.1:80"] == "private_address"
    assert targets["192.168.0.1:80"] == "private_address"


@browser
def test_private_websockets_are_blocked(
    local_server: LocalServer, test_config: CrawlConfig
) -> None:
    result = crawl(
        local_server.url("websocket-private.html"), replace(test_config, wait_until="networkidle")
    )
    targets = blocked_targets(result.visit)
    assert targets["10.255.255.1:80"] == "private_address"
    assert targets["172.16.0.1:443"] == "private_address"


@browser
def test_service_workers_are_blocked(local_server: LocalServer, test_config: CrawlConfig) -> None:
    result = crawl(
        local_server.url("service-worker.html"), replace(test_config, wait_until="networkidle")
    )
    assert result.visit.title == "sw-blocked"


@browser
def test_loopback_traffic_is_not_exempt_from_the_guard(local_server: LocalServer) -> None:
    """Chromium normally bypasses proxies for localhost; we must not."""
    config = CrawlConfig(timeout_ms=10_000)  # default policy: loopback disallowed
    from playwright.sync_api import sync_playwright

    with NetworkGuard(DEFAULT_POLICY) as guard, sync_playwright() as playwright:
        browser_ = crawler._launch(playwright, config, guard.proxy_url)
        try:
            # Bypass validate_url deliberately to exercise the network layer.
            result = crawler._visit(browser_, local_server.url("basic.html"), config, guard)
        finally:
            browser_.close()
    assert result.visit.outcome is Outcome.BLOCKED
    assert blocked_targets(result.visit)[f"127.0.0.1:{local_server.port}"] == "loopback_address"


# --- resource cleanup -------------------------------------------------------------
@browser
def test_browser_and_guard_are_closed_after_unexpected_error(
    monkeypatch, local_server: LocalServer, test_config: CrawlConfig
) -> None:
    from playwright.sync_api import Browser, BrowserContext, Page

    calls: list[str] = []
    for cls, name in ((Browser, "browser"), (BrowserContext, "context")):
        original = cls.close

        def spy(self, *a, _original=original, _name=name, **k):  # noqa: ANN001, ANN002, ANN003
            calls.append(_name)
            return _original(self, *a, **k)

        monkeypatch.setattr(cls, "close", spy)

    original_stop = NetworkGuard.stop

    def stop_spy(self):  # noqa: ANN001
        calls.append("guard")
        return original_stop(self)

    monkeypatch.setattr(NetworkGuard, "stop", stop_spy)

    def explode(self, *args, **kwargs):  # noqa: ANN001, ANN002, ANN003
        raise RuntimeError("simulated crash during navigation")

    monkeypatch.setattr(Page, "goto", explode)

    with pytest.raises(RuntimeError, match="simulated crash"):
        crawl(local_server.url("basic.html"), test_config)
    assert calls == ["context", "browser", "guard"]
