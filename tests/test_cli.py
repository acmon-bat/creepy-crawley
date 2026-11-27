"""CLI tests: argument handling and exit codes (crawler stubbed, no browser)."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from creepy_crawley import __version__, cli
from creepy_crawley.crawler import BrowserLaunchError, CrawlConfig
from creepy_crawley.models import CrawlResult, Outcome, VisitError
from tests.factories import make_visit


@pytest.fixture
def fake_crawl(monkeypatch):
    """Replace the real crawler and DNS validation; record the call."""
    calls: list[tuple[str, CrawlConfig]] = []
    state = {"result": CrawlResult(visit=make_visit()), "raise": None}

    def crawl(url: str, config: CrawlConfig) -> CrawlResult:
        calls.append((url, config))
        if state["raise"] is not None:
            raise state["raise"]
        return state["result"]

    monkeypatch.setattr(cli, "crawl", crawl)
    monkeypatch.setattr(cli, "validate_url", lambda url, policy: None)
    state["calls"] = calls
    return state


def test_success_exit_code_and_output(fake_crawl, tmp_path: Path, capsys) -> None:
    code = cli.main(["https://example.com/", "-o", str(tmp_path)])
    assert code == cli.EXIT_OK == 0
    files = list(tmp_path.glob("*.json"))
    assert len(files) == 1
    assert json.loads(files[0].read_text())["visit"]["outcome"] == "success"
    assert "Saved" in capsys.readouterr().out


def test_navigation_failure_saves_result_and_exits_1(fake_crawl, tmp_path: Path, capsys) -> None:
    fake_crawl["result"] = CrawlResult(
        visit=make_visit(
            final_url=None,
            title=None,
            http_status=None,
            outcome=Outcome.TIMEOUT,
            error=VisitError("timeout", "Timeout 30000ms exceeded."),
        )
    )
    code = cli.main(["https://example.com/", "-o", str(tmp_path)])
    assert code == cli.EXIT_NAVIGATION_FAILED == 1
    files = list(tmp_path.glob("*.json"))
    assert len(files) == 1
    assert json.loads(files[0].read_text())["visit"]["outcome"] == "timeout"
    assert "FAILED (timeout)" in capsys.readouterr().err


@pytest.mark.parametrize(
    "url",
    [
        "ftp://example.com/",
        "http://10.0.0.1/",
        "http://localhost:8000/",
        "https://u:p@example.com/",
        "nope",
    ],
)
def test_rejected_url_exits_2_without_launching(
    monkeypatch, tmp_path: Path, url: str, capsys
) -> None:
    def must_not_crawl(*args, **kwargs):  # noqa: ANN002, ANN003
        raise AssertionError("crawl() must not be called for a rejected URL")

    monkeypatch.setattr(cli, "crawl", must_not_crawl)
    code = cli.main([url, "-o", str(tmp_path)])
    assert code == cli.EXIT_REJECTED == 2
    assert list(tmp_path.iterdir()) == []
    assert "URL rejected" in capsys.readouterr().err


def test_browser_launch_failure_exits_3(fake_crawl, tmp_path: Path, capsys) -> None:
    fake_crawl["raise"] = BrowserLaunchError("Could not launch Chromium: missing")
    assert cli.main(["https://example.com/", "-o", str(tmp_path)]) == cli.EXIT_ENVIRONMENT == 3
    assert list(tmp_path.iterdir()) == []


def test_options_are_passed_to_crawler(fake_crawl, tmp_path: Path) -> None:
    cli.main(
        [
            "https://example.com/",
            "-o",
            str(tmp_path),
            "-t",
            "2.5",
            "--wait-until",
            "domcontentloaded",
        ]
    )
    url, config = fake_crawl["calls"][0]
    assert url == "https://example.com/"
    assert config.timeout_ms == 2500
    assert config.wait_until == "domcontentloaded"
    assert config.headless is True
    assert config.policy.allow_loopback is False


@pytest.mark.parametrize("value", ["0", "-1", "abc", "301"])
def test_invalid_timeout_is_a_usage_error(value: str, capsys) -> None:
    with pytest.raises(SystemExit) as info:
        cli.main(["https://example.com/", "--timeout", value])
    assert info.value.code == 2


def test_no_cli_option_enables_loopback(capsys) -> None:
    """Loopback access is test-only and must not be reachable from the CLI."""
    help_text = cli.build_parser().format_help().lower()
    assert "loopback" not in help_text and "private" not in help_text
    with pytest.raises(SystemExit):
        cli.main(["--allow-loopback", "http://127.0.0.1/"])


def test_module_entry_point_reports_version() -> None:
    completed = subprocess.run(
        [sys.executable, "-m", "creepy_crawley", "--version"],
        capture_output=True,
        text=True,
        check=True,
    )
    assert completed.stdout.strip() == f"creepy-crawley {__version__}"
