"""Command-line interface.

Exit codes:

* ``0`` – the page loaded (whatever its HTTP status) and the result was saved.
* ``1`` – navigation failed, timed out or was blocked; a result was still saved.
* ``2`` – the URL or arguments were rejected before any browser was launched.
* ``3`` – the browser could not be started, or the result could not be written.
"""

from __future__ import annotations

import argparse
import logging
import sys
from collections.abc import Sequence
from pathlib import Path

from creepy_crawley import TOOL_NAME, __version__
from creepy_crawley.crawler import (
    DEFAULT_TIMEOUT_MS,
    MAX_TIMEOUT_MS,
    WAIT_UNTIL_CHOICES,
    BrowserLaunchError,
    CrawlConfig,
    crawl,
)
from creepy_crawley.output import write_result
from creepy_crawley.safety import UnsafeTargetError, validate_url

EXIT_OK = 0
EXIT_NAVIGATION_FAILED = 1
EXIT_REJECTED = 2
EXIT_ENVIRONMENT = 3


def _timeout_seconds(value: str) -> float:
    try:
        seconds = float(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"invalid number: {value!r}") from None
    if not 0 < seconds <= MAX_TIMEOUT_MS / 1000:
        raise argparse.ArgumentTypeError(f"must be between 0 and {MAX_TIMEOUT_MS // 1000} seconds")
    return seconds


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=TOOL_NAME,
        description=(
            "Visit a single public http(s) URL in headless Chromium and save the "
            "result as JSON. For responsible, controlled privacy research only."
        ),
    )
    parser.add_argument("url", help="public http:// or https:// URL to visit")
    parser.add_argument(
        "-o",
        "--output-dir",
        type=Path,
        default=Path("output"),
        help="directory for JSON results (default: %(default)s)",
    )
    parser.add_argument(
        "-t",
        "--timeout",
        type=_timeout_seconds,
        default=DEFAULT_TIMEOUT_MS / 1000,
        metavar="SECONDS",
        help="navigation timeout in seconds (default: %(default)g)",
    )
    parser.add_argument(
        "--wait-until",
        choices=WAIT_UNTIL_CHOICES,
        default="load",
        help="navigation event to wait for (default: %(default)s)",
    )
    parser.add_argument(
        "--headed",
        action="store_true",
        help="show the browser window (for local debugging; requires a display)",
    )
    parser.add_argument("-v", "--verbose", action="store_true", help="enable debug logging")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.WARNING,
        format="%(levelname)s %(name)s: %(message)s",
    )

    config = CrawlConfig(
        timeout_ms=round(args.timeout * 1000),
        wait_until=args.wait_until,
        headless=not args.headed,
    )

    # Validate before launching anything (crawl() re-validates as defence in depth).
    try:
        validate_url(args.url, config.policy)
    except UnsafeTargetError as exc:
        print(f"error: URL rejected: {exc}", file=sys.stderr)
        return EXIT_REJECTED

    try:
        result = crawl(args.url, config)
    except UnsafeTargetError as exc:
        print(f"error: URL rejected: {exc}", file=sys.stderr)
        return EXIT_REJECTED
    except BrowserLaunchError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ENVIRONMENT

    try:
        path = write_result(result, args.output_dir)
    except OSError as exc:
        print(f"error: could not write result: {exc}", file=sys.stderr)
        return EXIT_ENVIRONMENT

    visit = result.visit
    if visit.succeeded:
        print(f"OK {visit.http_status} {visit.final_url} ({visit.navigation_duration_ms} ms)")
        print(f"Saved {path}")
        return EXIT_OK

    print(
        f"FAILED ({visit.outcome.value}): {visit.error.message if visit.error else ''}",
        file=sys.stderr,
    )
    print(f"Saved {path}")
    return EXIT_NAVIGATION_FAILED
