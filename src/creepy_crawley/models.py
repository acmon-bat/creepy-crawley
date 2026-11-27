"""Result data structures.

A crawl result has three reserved top-level sections:

``visit``
    What happened when the page was loaded: URLs, timing, status, browser.
``observations``
    Raw, factual records collected during the visit (future: requests,
    responses, cookies, browser API events). Each will carry a stable ``id``
    and ``type`` so findings can reference it.
``findings``
    Interpretations derived from observations (future: tracker matches,
    identifier candidates). Each will list the observation ids it relies on.

In this milestone ``observations`` and ``findings`` are always empty lists.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from enum import Enum, StrEnum
from typing import Any

from creepy_crawley import TOOL_NAME, __version__

#: Bump the minor version for backwards-compatible additions, major for breaking changes.
SCHEMA_VERSION = "0.1.0"


class Outcome(StrEnum):
    """How a visit ended."""

    SUCCESS = "success"  # navigation completed (any HTTP status, including 4xx/5xx)
    TIMEOUT = "timeout"  # navigation did not complete within the timeout
    BLOCKED = "blocked"  # the network guard refused the main navigation or a redirect hop
    NAVIGATION_ERROR = "navigation_error"  # other browser/network failure


@dataclass(frozen=True)
class ToolInfo:
    name: str = TOOL_NAME
    version: str = __version__


@dataclass(frozen=True)
class BrowserInfo:
    name: str
    version: str
    headless: bool


@dataclass(frozen=True)
class VisitError:
    type: str
    message: str


@dataclass(frozen=True)
class BlockedRequest:
    """A connection the network guard refused during the visit."""

    target: str
    reason: str
    method: str


@dataclass(frozen=True)
class Visit:
    """What happened when the page was loaded.

    The crawler follows the page's main frame to its final document, through HTTP
    redirects and script-initiated navigations. ``final_url``, ``http_status`` and
    ``title`` describe that final document and are ``None`` unless ``outcome`` is
    ``SUCCESS``. ``http_status`` and ``final_url`` always come from the same response.
    """

    requested_url: str
    final_url: str | None  # URL of the final main-frame document response
    title: str | None  # title of the final document
    http_status: int | None  # status of the final main-frame document response (never a 3xx hop)
    started_at: str  # ISO 8601 UTC, e.g. "2026-11-24T10:15:00.123Z"
    navigation_duration_ms: int  # navigation start until the final main-frame response or failure
    outcome: Outcome
    browser: BrowserInfo
    wait_until: str
    timeout_ms: int
    error: VisitError | None = None
    blocked_requests: list[BlockedRequest] = field(default_factory=list)

    @property
    def succeeded(self) -> bool:
        return self.outcome is Outcome.SUCCESS


@dataclass(frozen=True)
class CrawlResult:
    visit: Visit
    observations: list[dict[str, Any]] = field(default_factory=list)
    findings: list[dict[str, Any]] = field(default_factory=list)
    tool: ToolInfo = field(default_factory=ToolInfo)
    schema_version: str = SCHEMA_VERSION

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serialisable dict with a stable key order."""
        data = asdict(self, dict_factory=_enum_safe_dict)
        return {
            "schema_version": data["schema_version"],
            "tool": data["tool"],
            "visit": data["visit"],
            "observations": data["observations"],
            "findings": data["findings"],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> CrawlResult:
        """Rebuild a result from :meth:`to_dict` output (e.g. a loaded JSON file)."""
        v = dict(data["visit"])
        visit = Visit(
            requested_url=v["requested_url"],
            final_url=v["final_url"],
            title=v["title"],
            http_status=v["http_status"],
            started_at=v["started_at"],
            navigation_duration_ms=v["navigation_duration_ms"],
            outcome=Outcome(v["outcome"]),
            browser=BrowserInfo(**v["browser"]),
            wait_until=v["wait_until"],
            timeout_ms=v["timeout_ms"],
            error=VisitError(**v["error"]) if v.get("error") else None,
            blocked_requests=[BlockedRequest(**b) for b in v.get("blocked_requests", [])],
        )
        return cls(
            visit=visit,
            observations=list(data.get("observations", [])),
            findings=list(data.get("findings", [])),
            tool=ToolInfo(**data["tool"]),
            schema_version=data["schema_version"],
        )


def utc_now() -> datetime:
    return datetime.now(UTC)


def format_timestamp(moment: datetime) -> str:
    """Format an aware datetime as ISO 8601 UTC with millisecond precision and ``Z``."""
    if moment.tzinfo is None:
        raise ValueError("timestamp must be timezone-aware")
    return moment.astimezone(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _enum_safe_dict(items: list[tuple[str, Any]]) -> dict[str, Any]:
    return {key: (value.value if isinstance(value, Enum) else value) for key, value in items}
