"""Small builders for test data."""

from __future__ import annotations

from creepy_crawley.models import BrowserInfo, Outcome, Visit


def make_visit(**overrides) -> Visit:
    fields = dict(
        requested_url="https://example.com/",
        final_url="https://www.example.com/",
        title="Example Domain",
        http_status=200,
        started_at="2026-11-24T10:15:00.123Z",
        navigation_duration_ms=812,
        outcome=Outcome.SUCCESS,
        browser=BrowserInfo(name="chromium", version="157.0.8103.78", headless=True),
        wait_until="load",
        timeout_ms=30000,
    )
    fields.update(overrides)
    return Visit(**fields)
