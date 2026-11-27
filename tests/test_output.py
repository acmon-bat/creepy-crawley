"""Unit tests for JSON serialisation and output files."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from creepy_crawley.models import CrawlResult
from creepy_crawley.output import result_filename, to_json, write_result
from tests.factories import make_visit


def result_for(url: str, started_at: str = "2026-11-24T10:15:00.123Z", **kw) -> CrawlResult:
    return CrawlResult(visit=make_visit(requested_url=url, started_at=started_at, **kw))


@pytest.mark.parametrize(
    "url, expected",
    [
        ("https://example.com/", "example.com_20261124T101500Z.json"),
        ("https://WWW.Example.COM/path?q=1", "www.example.com_20261124T101500Z.json"),
        ("http://127.0.0.1:8080/", "127.0.0.1_8080_20261124T101500Z.json"),
        ("https://[2001:db8::1]/", "2001_db8_1_20261124T101500Z.json"),
        ("https://bücher.example/", "xn--bcher-kva.example_20261124T101500Z.json"),
    ],
)
def test_result_filename(url: str, expected: str) -> None:
    assert result_filename(result_for(url)) == expected


def test_filename_never_contains_path_separators() -> None:
    name = result_filename(result_for("https://a.example/../../etc/passwd"))
    assert "/" not in name and "\\" not in name and not name.startswith(".")


def test_to_json_is_valid_and_preserves_unicode() -> None:
    text = to_json(result_for("https://example.com/", title="Café ☕"))
    assert "Café ☕" in text  # not \u-escaped
    data = json.loads(text)
    assert data["visit"]["title"] == "Café ☕"
    assert text.endswith("\n")


def test_write_result_creates_directory_and_file(tmp_path: Path) -> None:
    out = tmp_path / "nested" / "output"
    result = result_for("https://example.com/")
    path = write_result(result, out)
    assert path.parent == out
    assert path.name == "example.com_20261124T101500Z.json"
    assert CrawlResult.from_dict(json.loads(path.read_text(encoding="utf-8"))) == result


def test_write_result_never_overwrites(tmp_path: Path) -> None:
    result = result_for("https://example.com/")
    first = write_result(result, tmp_path)
    second = write_result(result, tmp_path)
    third = write_result(result, tmp_path)
    assert first.name == "example.com_20261124T101500Z.json"
    assert second.name == "example.com_20261124T101500Z-1.json"
    assert third.name == "example.com_20261124T101500Z-2.json"
