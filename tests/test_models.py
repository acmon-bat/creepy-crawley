"""Unit tests for result construction."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta, timezone

import pytest

from creepy_crawley import __version__
from creepy_crawley.models import (
    SCHEMA_VERSION,
    BlockedRequest,
    CrawlResult,
    Outcome,
    VisitError,
    format_timestamp,
)
from tests.factories import make_visit


def test_result_has_reserved_top_level_sections_in_order() -> None:
    data = CrawlResult(visit=make_visit()).to_dict()
    assert list(data) == ["schema_version", "tool", "visit", "observations", "findings"]
    assert data["observations"] == []
    assert data["findings"] == []
    assert data["schema_version"] == SCHEMA_VERSION
    assert data["tool"] == {"name": "creepy-crawley", "version": __version__}


def test_visit_fields_are_serialised() -> None:
    visit = CrawlResult(visit=make_visit()).to_dict()["visit"]
    assert visit["requested_url"] == "https://example.com/"
    assert visit["final_url"] == "https://www.example.com/"
    assert visit["title"] == "Example Domain"
    assert visit["http_status"] == 200
    assert visit["started_at"] == "2026-11-24T10:15:00.123Z"
    assert visit["navigation_duration_ms"] == 812
    assert visit["outcome"] == "success"  # enum serialised as its value
    assert visit["browser"] == {"name": "chromium", "version": "157.0.8103.78", "headless": True}
    assert visit["error"] is None
    assert visit["blocked_requests"] == []


def test_failed_visit_records_error_and_blocked_requests() -> None:
    visit = make_visit(
        final_url=None,
        title=None,
        http_status=None,
        outcome=Outcome.BLOCKED,
        error=VisitError("blocked", "Network guard refused http://10.0.0.1/"),
        blocked_requests=[BlockedRequest("10.0.0.1:80", "private_address", "GET")],
    )
    data = CrawlResult(visit=visit).to_dict()["visit"]
    assert data["outcome"] == "blocked"
    assert data["error"] == {"type": "blocked", "message": "Network guard refused http://10.0.0.1/"}
    assert data["blocked_requests"] == [
        {"target": "10.0.0.1:80", "reason": "private_address", "method": "GET"}
    ]
    assert not visit.succeeded


def test_round_trip_through_dict() -> None:
    original = CrawlResult(
        visit=make_visit(
            outcome=Outcome.TIMEOUT,
            error=VisitError("timeout", "Timeout 30000ms exceeded."),
            blocked_requests=[BlockedRequest("[fd00::1]:443", "private_address", "CONNECT")],
        )
    )
    assert CrawlResult.from_dict(original.to_dict()) == original


def test_results_are_immutable() -> None:
    result = CrawlResult(visit=make_visit())
    with pytest.raises(AttributeError):
        result.visit = make_visit()  # type: ignore[misc]


def test_format_timestamp_is_utc_with_z_suffix() -> None:
    moment = datetime(2026, 11, 24, 10, 15, 0, 123456, tzinfo=UTC)
    assert format_timestamp(moment) == "2026-11-24T10:15:00.123Z"


def test_format_timestamp_converts_other_timezones_to_utc() -> None:
    moment = datetime(2026, 11, 24, 12, 0, tzinfo=timezone(timedelta(hours=2)))
    assert format_timestamp(moment) == "2026-11-24T10:00:00.000Z"


def test_format_timestamp_rejects_naive_datetimes() -> None:
    with pytest.raises(ValueError):
        format_timestamp(datetime(2026, 11, 24, 10, 0))
