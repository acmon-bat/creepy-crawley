"""CC-05 and CC-07: main-frame navigation attribution through the real browser path.

CC-05 (found in the v0.1.0 pre-release review): a page navigated itself by script to a
~200 KB URL. The network guard answered with its own ``431`` response, the destination
never received the request, and the crawler still recorded ``outcome: success`` with the
long URL as ``final_url`` and ``http_status`` 200 from the *first* document.

CC-07: ``http_status`` came from the response to ``page.goto()`` while ``final_url`` came
from ``page.url``, so after a script navigation they could describe different documents.

Required behaviour:

* a failed later main-frame navigation makes the visit unsuccessful;
* the guard never produces a page that could be attributed to the destination;
* ``http_status`` and ``final_url`` always describe the same, final main-frame response;
* subresource failures and statuses never affect the visit outcome or ``http_status``.
"""

from __future__ import annotations

from dataclasses import replace

import pytest
from playwright.sync_api import sync_playwright

from creepy_crawley import crawler
from creepy_crawley.crawler import CrawlConfig, crawl
from creepy_crawley.models import Outcome
from creepy_crawley.network_guard import NetworkGuard
from tests.conftest import FixtureHandler, LocalServer

pytestmark = pytest.mark.usefixtures("browser_ready")


def visit_with_guard(url: str, config: CrawlConfig):  # noqa: ANN201
    """Run the crawler's own launch/visit path, keeping the guard for inspection."""
    with NetworkGuard(config.policy) as guard, sync_playwright() as playwright:
        browser = crawler._launch(playwright, config, guard.proxy_url)
        try:
            result = crawler._visit(browser, url, config, guard)
        finally:
            browser.close()
        return result, guard.failures, guard.blocked


# --- CC-05: guard-generated responses must not become a "successful" visit --------
def test_regression_oversized_script_navigation_is_not_a_successful_visit(
    local_server: LocalServer, test_config: CrawlConfig
) -> None:
    """Reproduces CC-05: a script navigation to a ~200 KB URL."""
    seen_before = len(FixtureHandler.requests_seen)
    config = replace(test_config, wait_until="networkidle")
    result, failures, _ = visit_with_guard(local_server.url("js-navigate-oversized"), config)
    seen = FixtureHandler.requests_seen[seen_before:]
    visit = result.visit

    # The original page loaded from the destination...
    assert "/js-navigate-oversized" in seen
    # ...but the oversized navigation never reached it.
    assert not any(path.startswith("/oversized-target") for path in seen)

    # The guard refused the request without inventing a response (no synthetic 431).
    assert any(
        f.target == f"127.0.0.1:{local_server.port}"
        and f.message == "protocol_violation: request_head_too_large"
        for f in failures
    ), failures

    # The crawler reports the failed final navigation instead of a successful visit.
    assert visit.outcome is Outcome.NAVIGATION_ERROR
    assert visit.error is not None and visit.error.type == "connection_failed"
    assert "request_head_too_large" in visit.error.message
    assert len(visit.error.message) <= crawler.MAX_ERROR_MESSAGE
    # Nothing is attributed to the destination for the document it never served.
    assert visit.http_status is None
    assert visit.final_url is None
    assert visit.title is None


def test_script_navigation_to_private_address_is_blocked_not_successful(
    local_server: LocalServer, test_config: CrawlConfig
) -> None:
    visit = crawl(local_server.url("js-navigate-private"), test_config).visit
    assert visit.outcome is Outcome.BLOCKED
    assert visit.error is not None and visit.error.type == "blocked"
    assert {b.target: b.reason for b in visit.blocked_requests} == {
        "10.255.255.1:80": "private_address"
    }
    assert visit.http_status is None and visit.final_url is None and visit.title is None


def test_failed_subresources_do_not_fail_the_visit(
    local_server: LocalServer, test_config: CrawlConfig
) -> None:
    """Private subresources are refused, but the main document still loaded."""
    config = replace(test_config, wait_until="networkidle")
    visit = crawl(local_server.url("subresource-private.html"), config).visit
    assert visit.outcome is Outcome.SUCCESS
    assert visit.http_status == 200
    assert len(visit.blocked_requests) == 2


# --- CC-07: http_status and final_url describe the same final document -------------
@pytest.mark.parametrize("path", ["js-navigate-teapot", "js-navigate-teapot-after-load"])
def test_status_and_url_come_from_the_final_document(
    local_server: LocalServer, test_config: CrawlConfig, path: str
) -> None:
    """First document returns 200, a script then navigates to a 418 document."""
    visit = crawl(local_server.url(path), test_config).visit
    assert visit.outcome is Outcome.SUCCESS, visit.error
    assert visit.final_url == local_server.url("status/418")
    assert visit.http_status == 418
    assert visit.title == "Teapot Fixture"
    assert visit.requested_url == local_server.url(path)


def test_subresource_statuses_are_not_reported_as_http_status(
    local_server: LocalServer, test_config: CrawlConfig
) -> None:
    config = replace(test_config, wait_until="networkidle")
    visit = crawl(local_server.url("subresource-errors.html"), config).visit
    assert visit.outcome is Outcome.SUCCESS
    assert visit.http_status == 200  # not the image's 500 or fetch's 404
    assert visit.final_url == local_server.url("subresource-errors.html")
    assert visit.title == "Subresource Errors"


def test_http_redirect_reports_final_hop(local_server: LocalServer, test_config) -> None:
    visit = crawl(local_server.url("redirect-chain"), test_config).visit
    assert visit.outcome is Outcome.SUCCESS
    assert visit.final_url == local_server.url("basic.html")
    assert visit.http_status == 200  # the final document, not the 302 hops
