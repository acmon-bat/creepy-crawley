"""``_settle()`` must never wait beyond the visit deadline (final pre-validation fix).

Before the fix, ``_settle()`` always waited the full ``NAVIGATION_SETTLE_MS`` grace period
and could add ``_POLL_MS`` polls after the deadline, so ``--timeout`` was not a strict
bound. Every fixed wait is now capped at the time remaining. The semantics are unchanged:

* a final document that has already reached ``wait_until`` may be reported as a success
  when the remaining observation window runs out;
* a newer navigation that is still pending, or a final document that has not committed
  or reached ``wait_until``, is never reported as a success (it is a ``timeout``).

Two layers of evidence:

1. deterministic tests with a fake clock and a fake page, which record every wait
   ``_settle()`` requests and check it exactly against the remaining time;
2. real-browser tests, run with ``NAVIGATION_SETTLE_MS`` raised to 2 s and ``_POLL_MS``
   to 1 s, so an uncapped wait shows up as a multi-second overshoot rather than hiding
   inside scheduling tolerance.
"""

from __future__ import annotations

from time import perf_counter

import pytest
from playwright.sync_api import TimeoutError as PlaywrightTimeoutError
from playwright.sync_api import sync_playwright

from creepy_crawley import crawler
from creepy_crawley.crawler import CrawlConfig
from creepy_crawley.models import Outcome
from creepy_crawley.network_guard import NetworkGuard
from tests.conftest import LOOPBACK_TEST_POLICY, LocalServer

#: Allowance for Playwright round-trips and scheduling in the real-browser tests.
TOLERANCE_S = 0.3


# --- 1. deterministic: fake clock, fake page ---------------------------------------
class FakeClock:
    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now


class FakePage:
    """Records every wait; waiting advances the fake clock by exactly that long."""

    def __init__(self, clock: FakeClock, reaches_load_state: bool = True) -> None:
        self.clock = clock
        self.reaches_load_state = reaches_load_state
        self.main_frame = object()
        self.waits: list[tuple[float, float]] = []  # (clock at call, requested ms)

    def on(self, event: str, handler) -> None:  # noqa: ANN001
        pass

    def wait_for_timeout(self, ms: float) -> None:
        self.waits.append((self.clock.now, ms))
        self.clock.now += ms / 1000

    def wait_for_load_state(self, state: str, timeout: float) -> None:
        self.waits.append((self.clock.now, timeout))
        self.clock.now += timeout / 1000
        if not self.reaches_load_state:
            raise PlaywrightTimeoutError(f"Timeout {timeout}ms exceeded.")


def settle_with_fakes(monkeypatch, records, *, confirmed, deadline, reaches_load_state=True):  # noqa: ANN001, ANN201
    clock = FakeClock()
    monkeypatch.setattr(crawler, "perf_counter", clock)
    page = FakePage(clock, reaches_load_state)
    navigations = crawler._MainFrameNavigations(page)
    navigations.records.extend(records)
    config = CrawlConfig(policy=LOOPBACK_TEST_POLICY, wait_until="load")
    outcome, error, document = crawler._settle(page, navigations, config, deadline, confirmed)
    return outcome, error, document, page, clock


def assert_no_wait_past(deadline: float, page: FakePage, load_state_floor_ms: float = 0) -> None:
    for started, ms in page.waits:
        assert started + ms / 1000 <= deadline + load_state_floor_ms / 1000 + 1e-9, (
            f"wait of {ms} ms requested at t={started:.3f}s ends after the deadline {deadline}s"
        )


def test_confirmed_document_returns_success_when_window_expires(monkeypatch) -> None:
    """Semantics 1: the document goto() waited for may succeed at the deadline."""
    request = object()
    done = crawler._Navigation(request=request, url="http://a/", status=200, committed=True)
    outcome, error, document, page, clock = settle_with_fakes(
        monkeypatch, [done], confirmed=request, deadline=0.1
    )
    assert outcome is Outcome.SUCCESS and error is None and document is done
    assert_no_wait_past(0.1, page)
    assert clock.now <= 0.1 + 1e-9  # not the full 250 ms grace period


def test_pending_newer_navigation_times_out_at_deadline(monkeypatch) -> None:
    """Semantics 2: a newer navigation still in flight is never a success."""
    first_request = object()
    first = crawler._Navigation(request=first_request, url="http://a/", status=200, committed=True)
    pending = crawler._Navigation(request=object(), url="http://b/")  # never finishes
    outcome, error, document, page, clock = settle_with_fakes(
        monkeypatch, [first, pending], confirmed=first_request, deadline=0.4
    )
    assert outcome is Outcome.TIMEOUT and document is None
    assert_no_wait_past(0.4, page)


def test_uncommitted_final_document_times_out_at_deadline(monkeypatch) -> None:
    first_request = object()
    first = crawler._Navigation(request=first_request, url="http://a/", status=200, committed=True)
    responded = crawler._Navigation(request=object(), url="http://b/", status=200)  # no commit
    outcome, error, document, page, clock = settle_with_fakes(
        monkeypatch, [first, responded], confirmed=first_request, deadline=0.4
    )
    assert outcome is Outcome.TIMEOUT and document is None
    assert_no_wait_past(0.4, page)


def test_final_document_never_reaching_wait_until_times_out_at_deadline(monkeypatch) -> None:
    first_request = object()
    first = crawler._Navigation(request=first_request, url="http://a/", status=200, committed=True)
    committed = crawler._Navigation(request=object(), url="http://b/", status=200, committed=True)
    outcome, error, document, page, clock = settle_with_fakes(
        monkeypatch,
        [first, committed],
        confirmed=first_request,
        deadline=0.4,
        reaches_load_state=False,
    )
    assert outcome is Outcome.TIMEOUT and document is None
    # wait_for_load_state is given the remaining time, with a 1 ms floor.
    assert_no_wait_past(0.4, page, load_state_floor_ms=1)


def test_waits_stop_entirely_once_the_deadline_has_passed(monkeypatch) -> None:
    request = object()
    done = crawler._Navigation(request=request, url="http://a/", status=200, committed=True)
    clock = FakeClock()
    clock.now = 5.0  # already past the deadline when _settle() starts
    monkeypatch.setattr(crawler, "perf_counter", clock)
    page = FakePage(clock)
    navigations = crawler._MainFrameNavigations(page)
    navigations.records.append(done)
    config = CrawlConfig(policy=LOOPBACK_TEST_POLICY)
    outcome, _, document = crawler._settle(page, navigations, config, 1.0, request)
    assert outcome is Outcome.SUCCESS and document is done
    assert page.waits == []  # no fixed wait at all after the deadline


# --- 2. real browser, with the fixed waits made deliberately long ------------------
def settle_in_browser(local_server: LocalServer, path: str, budget_s: float):  # noqa: ANN201
    """goto() normally, then run _settle() with a deadline ``budget_s`` from now."""
    config = CrawlConfig(policy=LOOPBACK_TEST_POLICY, timeout_ms=10_000, wait_until="load")
    with NetworkGuard(config.policy) as guard, sync_playwright() as playwright:
        browser = crawler._launch(playwright, config, guard.proxy_url)
        try:
            page = browser.new_page()
            navigations = crawler._MainFrameNavigations(page)
            response = page.goto(local_server.url(path), wait_until="load")
            start = perf_counter()
            outcome, error, document = crawler._settle(
                page, navigations, config, start + budget_s, response.request
            )
            elapsed = perf_counter() - start
        finally:
            browser.close()
    return outcome, error, document, elapsed


@pytest.fixture
def long_fixed_waits(monkeypatch) -> None:  # noqa: PT004
    monkeypatch.setattr(crawler, "NAVIGATION_SETTLE_MS", 2_000)
    monkeypatch.setattr(crawler, "_POLL_MS", 1_000)


@pytest.mark.usefixtures("browser_ready", "long_fixed_waits")
def test_browser_settle_success_stays_within_deadline(local_server: LocalServer) -> None:
    outcome, error, document, elapsed = settle_in_browser(local_server, "basic.html", 0.2)
    assert outcome is Outcome.SUCCESS, error
    assert document is not None and document.status == 200
    assert elapsed <= 0.2 + TOLERANCE_S, f"_settle() took {elapsed:.2f}s for a 0.2s budget"


@pytest.mark.usefixtures("browser_ready", "long_fixed_waits")
def test_browser_settle_pending_navigation_times_out_within_deadline(
    local_server: LocalServer,
) -> None:
    """The next navigation's response takes 5 s; the budget is 0.3 s."""
    outcome, error, document, elapsed = settle_in_browser(
        local_server, "navigate-to-slow-in-load-handler", 0.3
    )
    assert outcome is Outcome.TIMEOUT and document is None, (outcome, error)
    assert elapsed <= 0.3 + TOLERANCE_S, f"_settle() took {elapsed:.2f}s for a 0.3s budget"


@pytest.mark.usefixtures("browser_ready", "long_fixed_waits")
def test_browser_settle_unloaded_final_document_times_out_within_deadline(
    local_server: LocalServer,
) -> None:
    """The next document responds at once but needs ~3 s to load; the budget is 0.5 s."""
    outcome, error, document, elapsed = settle_in_browser(
        local_server, "navigate-in-load-handler", 0.5
    )
    assert outcome is Outcome.TIMEOUT and document is None, (outcome, error)
    assert elapsed <= 0.5 + TOLERANCE_S, f"_settle() took {elapsed:.2f}s for a 0.5s budget"
