"""Final-document settling and 204/205 navigations (final Day 2 review, items 2 and 3).

Item 2: when a page navigates synchronously inside the handler for the very event that
``page.goto()`` waits for (``DOMContentLoaded`` or ``load``), ``goto()`` returns for the
*first* page while the second navigation is already under way. The crawler must then wait
until the second document has committed and reached the configured ``wait_until``
condition, within the visit timeout. Before the fix it reported success as soon as the
second document's response arrived (observed: title ``"B initial"`` instead of ``"B loaded"``).

Item 3: Chromium never commits a main-frame navigation answered with 204 or 205: the
response event fires, then the request fails with ``net::ERR_ABORTED``, and the previous
document stays. Creepy Crawley therefore never treats a 204/205 navigation as the final
document:

* the only navigation is 204/205: ``navigation_error``, no URL, status or title;
* a page navigates to 204/205: the page itself remains the final document.

The slow fixture page (``/slow-stages``) delays ``DOMContentLoaded`` by ~1.5 s with a
parser-blocking script and ``load`` by a further ~1.5 s with a slow image; its title
records the stage reached ("B initial" → "B dcl" → "B loaded").
"""

from __future__ import annotations

from dataclasses import replace

import pytest

from creepy_crawley.crawler import CrawlConfig, crawl
from creepy_crawley.models import Outcome
from tests.conftest import LocalServer

pytestmark = pytest.mark.usefixtures("browser_ready")

#: Titles that prove the final document reached each wait condition.
TITLES_REACHED = {
    "commit": {"", "B initial", "B dcl", "B loaded"},
    "domcontentloaded": {"B dcl", "B loaded"},
    "load": {"B loaded"},
    "networkidle": {"B loaded"},
}


# --- item 2: the final document must reach the wait condition -----------------------
@pytest.mark.parametrize(
    "path, wait_until",
    [
        # The two combinations that were reported prematurely before the fix:
        ("navigate-in-dcl-handler", "domcontentloaded"),
        ("navigate-in-load-handler", "load"),
        # The other combinations, which must stay correct:
        ("navigate-in-dcl-handler", "load"),
        ("navigate-in-dcl-handler", "networkidle"),
        ("navigate-in-load-handler", "domcontentloaded"),
        ("navigate-in-load-handler", "networkidle"),
    ],
)
def test_final_document_reaches_wait_condition_before_success(
    local_server: LocalServer, test_config: CrawlConfig, path: str, wait_until: str
) -> None:
    config = replace(test_config, wait_until=wait_until, timeout_ms=15_000)
    visit = crawl(local_server.url(path), config).visit
    assert visit.outcome is Outcome.SUCCESS, visit.error
    assert visit.final_url == local_server.url("slow-stages")
    assert visit.http_status == 200
    assert visit.title in TITLES_REACHED[wait_until], (
        f"reported before the final document reached {wait_until!r}: title={visit.title!r}"
    )


@pytest.mark.parametrize("path", ["navigate-in-dcl-handler", "navigate-in-load-handler"])
def test_commit_never_pairs_the_first_title_with_the_final_url(
    local_server: LocalServer, test_config: CrawlConfig, path: str
) -> None:
    visit = crawl(local_server.url(path), replace(test_config, wait_until="commit")).visit
    assert visit.outcome is Outcome.SUCCESS, visit.error
    assert visit.final_url == local_server.url("slow-stages")
    assert visit.title != "Kept Document"  # the first page's title must not leak through


def test_final_document_that_cannot_load_in_time_is_a_timeout(
    local_server: LocalServer, test_config: CrawlConfig
) -> None:
    """The first page loads quickly; the final page needs ~3 s to load; timeout is 1 s."""
    config = replace(test_config, wait_until="load", timeout_ms=1_000)
    visit = crawl(local_server.url("navigate-in-load-handler"), config).visit
    assert visit.outcome is Outcome.TIMEOUT
    assert visit.error is not None and visit.error.type == "timeout"
    assert visit.http_status is None and visit.final_url is None and visit.title is None


# --- item 3: 204 and 205 never become the final document ----------------------------
@pytest.mark.parametrize("status", [204, 205])
def test_direct_no_content_navigation_loads_no_document(
    local_server: LocalServer, test_config: CrawlConfig, status: int
) -> None:
    visit = crawl(local_server.url(f"status/{status}"), test_config).visit
    assert visit.outcome is Outcome.NAVIGATION_ERROR
    assert visit.error is not None and visit.error.type == "navigation_error"
    assert f"HTTP {status}" in visit.error.message
    assert "no document was loaded" in visit.error.message
    assert visit.http_status is None and visit.final_url is None and visit.title is None


@pytest.mark.parametrize("status", [204, 205])
def test_script_navigation_to_no_content_keeps_the_current_document(
    local_server: LocalServer, test_config: CrawlConfig, status: int
) -> None:
    path = f"navigate-to-{status}-in-load-handler"
    visit = crawl(local_server.url(path), test_config).visit
    assert visit.outcome is Outcome.SUCCESS, visit.error
    # URL, status and title all describe the document that is still displayed.
    assert visit.final_url == local_server.url(path)
    assert visit.http_status == 200
    assert visit.title == "Kept Document"
    assert visit.requested_url == local_server.url(path)
