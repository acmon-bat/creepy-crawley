"""Keep the published sample outputs honest: same structure as real output."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from creepy_crawley.crawler import crawl
from creepy_crawley.models import CrawlResult
from tests.conftest import LocalServer

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"
SAMPLES = {
    "local-fixture-blocked-subresources.json": "subresource-private.html",
    "local-fixture-blocked-redirect.json": "redirect-metadata",
}


def shape(value):  # noqa: ANN001, ANN201
    """Structure of a JSON value: keys and types, not contents."""
    if isinstance(value, dict):
        return {key: shape(item) for key, item in value.items()}
    if isinstance(value, list):
        return [shape(value[0])] if value else []
    return type(value).__name__


def unordered(entries: list[dict]) -> list[tuple]:
    """Entries as a sorted list of their full contents: same entries, same counts, any order.

    Concurrent subresource connections can reach the network guard in either order, so
    the order of ``blocked_requests`` is not guaranteed; every field of every entry is
    still compared exactly, and duplicates still count.
    """
    return sorted(tuple(sorted(entry.items())) for entry in entries)


@pytest.mark.parametrize("name", sorted(SAMPLES))
def test_sample_parses_with_current_models(name: str) -> None:
    data = json.loads((EXAMPLES / name).read_text(encoding="utf-8"))
    assert CrawlResult.from_dict(data).to_dict() == data


@pytest.mark.usefixtures("browser_ready")
@pytest.mark.parametrize("name", sorted(SAMPLES))
def test_sample_matches_freshly_generated_output(
    name: str, local_server: LocalServer, test_config
) -> None:
    from dataclasses import replace

    sample = json.loads((EXAMPLES / name).read_text(encoding="utf-8"))
    config = replace(test_config, wait_until="networkidle", timeout_ms=30_000)
    fresh = crawl(local_server.url(SAMPLES[name]), config).to_dict()
    assert shape(fresh) == shape(sample)
    assert fresh["visit"]["outcome"] == sample["visit"]["outcome"]
    assert unordered(fresh["visit"]["blocked_requests"]) == unordered(
        sample["visit"]["blocked_requests"]
    )
