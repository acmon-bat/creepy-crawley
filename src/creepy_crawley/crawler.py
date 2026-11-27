"""Browser collection: launch Chromium, visit one URL, return a :class:`CrawlResult`.

This module owns the Playwright lifecycle only. URL validation lives in
:mod:`creepy_crawley.safety`, network enforcement in
:mod:`creepy_crawley.network_guard`, result types in :mod:`creepy_crawley.models`
and file output in :mod:`creepy_crawley.output`.
"""

from __future__ import annotations

import logging
import os
from dataclasses import dataclass
from time import perf_counter
from typing import Any
from urllib.parse import urlsplit

from playwright.sync_api import Browser, Page, Playwright, sync_playwright
from playwright.sync_api import Error as PlaywrightError
from playwright.sync_api import TimeoutError as PlaywrightTimeoutError

from creepy_crawley.models import (
    BlockedRequest,
    BrowserInfo,
    CrawlResult,
    Outcome,
    Visit,
    VisitError,
    format_timestamp,
    utc_now,
)
from creepy_crawley.network_guard import NetworkGuard, format_target
from creepy_crawley.safety import DEFAULT_POLICY, Resolver, TargetPolicy, validate_url

logger = logging.getLogger(__name__)

WAIT_UNTIL_CHOICES = ("commit", "domcontentloaded", "load", "networkidle")
DEFAULT_TIMEOUT_MS = 30_000
MAX_TIMEOUT_MS = 300_000
MAX_ERROR_MESSAGE = 500
MAX_URL_IN_MESSAGE = 200

#: After the wait condition is met, how long to keep watching for a main-frame navigation
#: started by script (for example ``location.replace()`` in an ``onload`` handler).
#: Navigations that start later than this are not observed.
NAVIGATION_SETTLE_MS = 250
_POLL_MS = 50

#: Chromium never commits a main-frame navigation answered with these statuses: the
#: request fails with ``net::ERR_ABORTED`` and the previous document stays.
NO_CONTENT_STATUSES = {204: "No Content", 205: "Reset Content"}

#: Optional override for the Chromium binary (e.g. a pre-installed browser).
CHROMIUM_PATH_ENV = "CREEPY_CRAWLEY_CHROMIUM_PATH"

# Extra Chromium switches. Everything else is left at Playwright defaults so the
# browser behaves as much like a normal Chromium as possible.
_CHROMIUM_ARGS = (
    # Stop WebRTC from sending UDP outside the proxy (it would bypass the guard).
    "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
    "--dns-prefetch-disable",
)


class BrowserLaunchError(RuntimeError):
    """Chromium could not be started (missing binary, missing system libraries...)."""


@dataclass(frozen=True)
class CrawlConfig:
    timeout_ms: int = DEFAULT_TIMEOUT_MS
    wait_until: str = "load"
    headless: bool = True
    policy: TargetPolicy = DEFAULT_POLICY
    executable_path: str | None = None

    def __post_init__(self) -> None:
        if not 0 < self.timeout_ms <= MAX_TIMEOUT_MS:
            raise ValueError(f"timeout_ms must be between 1 and {MAX_TIMEOUT_MS}")
        if self.wait_until not in WAIT_UNTIL_CHOICES:
            raise ValueError(f"wait_until must be one of {', '.join(WAIT_UNTIL_CHOICES)}")


def crawl(
    url: str,
    config: CrawlConfig | None = None,
    resolver: Resolver | None = None,
) -> CrawlResult:
    """Visit ``url`` once in a fresh browser and return what was observed.

    Raises :class:`~creepy_crawley.safety.UnsafeTargetError` before launching
    anything if the URL is rejected, and :class:`BrowserLaunchError` if Chromium
    cannot start. Navigation failures do *not* raise: they are recorded in the
    returned result with a non-success outcome.
    """
    config = config or CrawlConfig()
    target = validate_url(url, config.policy, resolver)

    with NetworkGuard(config.policy, resolver) as guard, sync_playwright() as playwright:
        browser = _launch(playwright, config, guard.proxy_url)
        try:
            return _visit(browser, target.url, config, guard)
        finally:
            browser.close()


def _launch(playwright: Playwright, config: CrawlConfig, proxy_url: str) -> Browser:
    executable = config.executable_path or os.environ.get(CHROMIUM_PATH_ENV) or None
    try:
        return playwright.chromium.launch(
            headless=config.headless,
            executable_path=executable,
            # "<-loopback>" removes Chromium's implicit proxy bypass for
            # localhost, so loopback traffic is checked by the guard too.
            proxy={"server": proxy_url, "bypass": "<-loopback>"},
            args=list(_CHROMIUM_ARGS),
        )
    except PlaywrightError as exc:
        raise BrowserLaunchError(
            f"Could not launch Chromium: {_first_line(exc)}. "
            "Run 'python -m playwright install chromium' (and on Linux possibly "
            "'python -m playwright install-deps chromium')."
        ) from exc


@dataclass
class _Navigation:
    """One main-frame navigation request (each redirect hop is its own request)."""

    request: Any
    url: str
    status: int | None = None
    failure: str | None = None
    finished_at: float | None = None
    committed: bool = False  # the main frame committed this navigation's document

    @property
    def finished(self) -> bool:
        return self.status is not None or self.failure is not None

    @property
    def no_content(self) -> bool:
        """Answered with 204/205: Chromium keeps the previous document."""
        return self.status in NO_CONTENT_STATUSES


class _MainFrameNavigations:
    """Record main-frame navigation requests and how each one ended.

    Only requests for which ``is_navigation_request()`` is true *and* whose frame is the
    page's main frame are recorded, so subresources and iframes never count.
    """

    def __init__(self, page: Page) -> None:
        self._page = page
        self.records: list[_Navigation] = []
        self.settled_at: float | None = None
        page.on("request", self._on_request)
        page.on("response", self._on_response)
        page.on("requestfailed", self._on_failed)
        page.on("framenavigated", self._on_frame_navigated)

    @property
    def last(self) -> _Navigation | None:
        return self.records[-1] if self.records else None

    def document(self) -> _Navigation | None:
        """The newest navigation that produced the current document, if it has one.

        204/205 navigations are skipped (they do not replace the document). Returns
        ``None`` if the newest document-producing navigation failed or none exists.
        """
        for navigation in reversed(self.records):
            if navigation.no_content:
                continue
            ok = navigation.status is not None and navigation.failure is None
            return navigation if ok else None
        return None

    def _is_main_frame_navigation(self, request: Any) -> bool:
        try:
            return request.is_navigation_request() and request.frame == self._page.main_frame
        except PlaywrightError:  # e.g. service-worker requests have no frame
            return False

    def _find(self, request: Any) -> _Navigation | None:
        return next((n for n in reversed(self.records) if n.request is request), None)

    def _on_request(self, request: Any) -> None:
        if self._is_main_frame_navigation(request):
            self.records.append(_Navigation(request=request, url=request.url))

    def _on_response(self, response: Any) -> None:
        navigation = self._find(response.request)
        if navigation is not None and navigation.status is None:
            navigation.status = response.status
            navigation.finished_at = perf_counter()

    def _on_failed(self, request: Any) -> None:
        navigation = self._find(request)
        if navigation is not None:
            navigation.failure = request.failure or "unknown error"
            navigation.finished_at = perf_counter()

    def _on_frame_navigated(self, frame: Any) -> None:
        if frame != self._page.main_frame:
            return
        url = _without_fragment(frame.url)
        for navigation in reversed(self.records):
            if not navigation.committed and _without_fragment(navigation.url) == url:
                navigation.committed = True
                return


def _visit(browser: Browser, url: str, config: CrawlConfig, guard: NetworkGuard) -> CrawlResult:
    context = browser.new_context(
        service_workers="block",  # SW traffic is harder to attribute; block for now
        accept_downloads=False,
    )
    try:
        page = context.new_page()
        navigations = _MainFrameNavigations(page)

        started_at = utc_now()
        start = perf_counter()
        deadline = start + config.timeout_ms / 1000
        outcome = Outcome.SUCCESS
        error: VisitError | None = None
        goto_request = None  # the navigation whose document goto() waited for
        try:
            response = page.goto(url, timeout=config.timeout_ms, wait_until=config.wait_until)
            goto_request = response.request if response is not None else None
        except PlaywrightTimeoutError as exc:
            outcome, error = Outcome.TIMEOUT, VisitError("timeout", _first_line(exc))
        except PlaywrightError as exc:
            # A script navigation that replaces the first document interrupts goto();
            # that is not a failure in itself. The final navigation decides below.
            if "interrupted by another navigation" not in str(exc):
                outcome, error = (
                    Outcome.NAVIGATION_ERROR,
                    VisitError("navigation_error", _first_line(exc)),
                )
        goto_finished = perf_counter()

        document = None
        if outcome is Outcome.SUCCESS:
            outcome, error, document = _settle(page, navigations, config, deadline, goto_request)
        final = navigations.last

        if outcome is not Outcome.SUCCESS and final is not None:
            # Explain the failure using what the guard saw for the last main-frame hop.
            target = _target_of(final.url)
            block = next((b for b in guard.blocked if b.target == target), None)
            failure = next((f for f in guard.failures if f.target == target), None)
            if block is not None:
                outcome = Outcome.BLOCKED
                error = VisitError(
                    "blocked", f"Network guard refused {_short(final.url)} ({block.reason})"
                )
            elif failure is not None and outcome is Outcome.NAVIGATION_ERROR:
                error = VisitError(
                    "connection_failed",
                    f"Network guard could not complete the connection to {target} "
                    f"for {_short(final.url)}: {failure.message}",
                )
            elif final.no_content and outcome is Outcome.NAVIGATION_ERROR:
                error = VisitError("navigation_error", _no_content_message(final))

        reference = document or final
        ended = max(
            goto_finished,
            (reference.finished_at if reference else None) or goto_finished,  # None if unfinished
            navigations.settled_at or goto_finished,
        )
        duration_ms = round((ended - start) * 1000)
        if outcome is Outcome.SUCCESS and document is not None:
            # http_status, final_url and title describe the same, final main-frame document.
            final_url, http_status, title = document.url, document.status, _safe_title(page)
        else:
            final_url, http_status, title = None, None, None
        blocked = guard.blocked
    finally:
        context.close()

    visit = Visit(
        requested_url=url,
        final_url=final_url,
        title=title,
        http_status=http_status,
        started_at=format_timestamp(started_at),
        navigation_duration_ms=duration_ms,
        outcome=outcome,
        browser=BrowserInfo(name="chromium", version=browser.version, headless=config.headless),
        wait_until=config.wait_until,
        timeout_ms=config.timeout_ms,
        error=_truncate(error),
        blocked_requests=[BlockedRequest(b.target, b.reason, b.method) for b in blocked],
    )
    return CrawlResult(visit=visit)


def _settle(
    page: Page,
    navigations: _MainFrameNavigations,
    config: CrawlConfig,
    deadline: float,
    confirmed: Any,
) -> tuple[Outcome, VisitError | None, _Navigation | None]:
    """After goto(): follow script navigations to the final main-frame document.

    The final document comes from the newest main-frame navigation that produced one
    (204/205 navigations never replace the document and are skipped). ``confirmed`` is the
    request whose document ``page.goto()`` already waited for. Any other final navigation
    must first commit and then reach ``config.wait_until``. Everything is bounded by
    ``deadline``: every fixed wait is capped at the time remaining (``_wait_within``).
    """
    _wait_within(page, NAVIGATION_SETTLE_MS, deadline)
    while True:
        last = navigations.last
        if last is None:
            return _fail("navigation_error", "No main-frame navigation was observed")
        if not last.finished:
            if perf_counter() >= deadline:
                return _fail(
                    "timeout",
                    f"Main-frame navigation to {_short(last.url)} did not complete in time",
                )
            _wait_within(page, _POLL_MS, deadline)
            continue
        if last.failure is not None and not last.no_content:
            return _fail(
                "navigation_error",
                f"Main-frame navigation to {_short(last.url)} failed: {last.failure}",
            )
        document = navigations.document()
        if document is None:  # only 204/205 navigations: no document was loaded
            return _fail("navigation_error", _no_content_message(last))
        if document.request is not confirmed:
            problem = _wait_for_document(page, navigations, document, config, deadline)
            if problem is not None:
                return problem
            if navigations.last is last:  # not superseded while waiting
                confirmed = document.request
                navigations.settled_at = perf_counter()
            _wait_within(page, _POLL_MS, deadline)  # observe an immediate further navigation
            continue
        if navigations.last is last:
            return Outcome.SUCCESS, None, document
        # A newer navigation started; evaluate it on the next pass.


def _wait_for_document(
    page: Page,
    navigations: _MainFrameNavigations,
    document: _Navigation,
    config: CrawlConfig,
    deadline: float,
) -> tuple[Outcome, VisitError | None, None] | None:
    """Wait until ``document`` has committed and reached ``wait_until`` (bounded).

    Returns a failure tuple on timeout, or ``None`` when done or superseded (the caller
    re-evaluates). Waiting for the commit first matters: before it, the page's load state
    still belongs to the previous document, which may already have reached the condition.
    """
    count = len(navigations.records)
    while not document.committed:
        if len(navigations.records) != count or document.failure is not None:
            return None  # superseded or failed: the caller re-evaluates
        if perf_counter() >= deadline:
            return _fail("timeout", f"{_short(document.url)} was not displayed in time")
        _wait_within(page, _POLL_MS, deadline)
    if config.wait_until == "commit":
        return None
    remaining = max(1, round((deadline - perf_counter()) * 1000))
    try:
        page.wait_for_load_state(config.wait_until, timeout=remaining)
    except PlaywrightTimeoutError:
        return _fail(
            "timeout", f"{_short(document.url)} did not reach '{config.wait_until}' in time"
        )
    except PlaywrightError:
        return None  # the page navigated again; the caller re-evaluates
    return None


def _wait_within(page: Page, ms: float, deadline: float) -> None:
    """Wait up to ``ms`` milliseconds, but never past ``deadline`` (no wait once it passed)."""
    remaining_ms = (deadline - perf_counter()) * 1000
    if remaining_ms > 0:
        page.wait_for_timeout(min(ms, remaining_ms))


def _fail(kind: str, message: str) -> tuple[Outcome, VisitError, None]:
    outcome = Outcome.TIMEOUT if kind == "timeout" else Outcome.NAVIGATION_ERROR
    return outcome, VisitError(kind, message), None


def _no_content_message(navigation: _Navigation) -> str:
    phrase = NO_CONTENT_STATUSES.get(navigation.status or 0, "")
    return (
        f"Main-frame navigation to {_short(navigation.url)} returned HTTP {navigation.status} "
        f"({phrase}); no document was loaded"
    )


def _without_fragment(url: str) -> str:
    return url.split("#", 1)[0]


def _target_of(url: str) -> str:
    parts = urlsplit(url)
    port = parts.port or (443 if parts.scheme == "https" else 80)
    return format_target(parts.hostname or "", port)


def _safe_title(page: Page) -> str | None:
    try:
        return page.title()
    except PlaywrightError:
        logger.debug("Could not read page title", exc_info=True)
        return None


def _short(url: str) -> str:
    return url if len(url) <= MAX_URL_IN_MESSAGE else url[:MAX_URL_IN_MESSAGE] + "…"


def _truncate(error: VisitError | None) -> VisitError | None:
    if error is None or len(error.message) <= MAX_ERROR_MESSAGE:
        return error
    return VisitError(error.type, error.message[: MAX_ERROR_MESSAGE - 1] + "…")


def _first_line(exc: BaseException) -> str:
    text = str(exc).strip().splitlines()
    message = text[0] if text else exc.__class__.__name__
    return message[:MAX_ERROR_MESSAGE]
