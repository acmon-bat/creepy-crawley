"""Shared fixtures: a local HTTP server and a browser-availability check.

No test in the default suite contacts the public internet.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Iterator
from dataclasses import dataclass
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from creepy_crawley.crawler import CrawlConfig
from creepy_crawley.safety import TargetPolicy

FIXTURES = Path(__file__).parent / "fixtures"
SLOW_RESPONSE_SECONDS = 5.0

#: Test-only policy. Loopback is permitted so the browser can reach the local
#: fixture server; private, link-local and reserved ranges remain blocked.
LOOPBACK_TEST_POLICY = TargetPolicy(allow_loopback=True)

REDIRECTS = {
    "/redirect": "/basic.html",
    "/redirect-chain": "/redirect",
    "/redirect-private": "http://10.255.255.1/",
    "/redirect-metadata": "http://169.254.169.254/latest/meta-data/",
    "/redirect-private-https": "https://192.168.1.1/",
    "/redirect-ipv6-ula": "http://[fd00::1]/",
    "/redirect-ipv6-link-local": "http://[fe80::1]/",
    "/redirect-ipv4-mapped": "http://[::ffff:10.0.0.1]/",
    "/redirect-decimal-ip": "http://167772161/",  # 10.0.0.1 in decimal notation
}

#: Pages whose inline script immediately navigates the main frame elsewhere.
SCRIPT_NAVIGATIONS = {
    # CC-05: a ~200 KB URL; its request head exceeds the guard's 64 KiB limit.
    "/js-navigate-oversized": '"/oversized-target?" + "a".repeat(200000)',
    # CC-07: the final document has a different status (418) from the first (200).
    "/js-navigate-teapot": '"/status/418"',
    # A script navigation to a private address must be blocked, not reported as success.
    "/js-navigate-private": '"http://10.255.255.1/"',
}

#: Settling regression (final-review item 2): page B responds immediately, but its
#: DOMContentLoaded is delayed by a parser-blocking script and its load event by a slow
#: image. Its title records which stage it reached.
SLOW_STAGES_PAGE = (
    b"<!doctype html><title>B initial</title><script>"
    b'document.addEventListener("DOMContentLoaded", () => { document.title = "B dcl"; });'
    b'addEventListener("load", () => { document.title = "B loaded"; });</script>'
    b'<script src="/slow-script"></script><img src="/slow-image" alt="">'
)
SLOW_RESOURCE_SECONDS = 1.5

#: Pages whose script navigates synchronously inside an event handler, i.e. in the same
#: instant page.goto() sees its wait condition for the first page.
HANDLER_NAVIGATIONS = {
    "/navigate-in-dcl-handler": (
        'document.addEventListener("DOMContentLoaded", ',
        '"/slow-stages"',
    ),
    "/navigate-in-load-handler": ('addEventListener("load", ', '"/slow-stages"'),
    # 204/205 never replace the document: the first page stays the final document.
    "/navigate-to-204-in-load-handler": ('addEventListener("load", ', '"/status/204"'),
    "/navigate-to-205-in-load-handler": ('addEventListener("load", ', '"/status/205"'),
    # Deadline regression: the next navigation's response takes SLOW_RESPONSE_SECONDS.
    "/navigate-to-slow-in-load-handler": ('addEventListener("load", ', '"/slow"'),
}

#: A response the network guard must refuse: a bare LF hides a Connection header.
MALFORMED_RESPONSE = (
    b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nX-A: 1\nConnection: keep-alive\r\n"
    b"Content-Length: 30\r\n\r\n<title>Should not render</title>"
)


class FixtureHandler(SimpleHTTPRequestHandler):
    """Serve tests/fixtures plus a few dynamic routes.

    ``requests_seen`` records every request path (with query) the server received,
    so tests can assert what did, or did not, reach the destination.
    """

    requests_seen: list[str] = []  # noqa: RUF012 - shared, append-only test record

    def __init__(self, *args, **kwargs):  # noqa: ANN002, ANN003
        super().__init__(*args, directory=str(FIXTURES), **kwargs)

    def log_message(self, format, *args):  # noqa: A002, ANN001, ANN002
        pass  # keep pytest output clean

    def do_GET(self) -> None:  # noqa: N802
        FixtureHandler.requests_seen.append(self.path)
        path = self.path.split("?", 1)[0]
        if path in SCRIPT_NAVIGATIONS:
            script = f"location.replace({SCRIPT_NAVIGATIONS[path]});"
            self._html(
                200, f"<!doctype html><title>start</title><script>{script}</script>".encode()
            )
        elif path == "/js-navigate-teapot-after-load":
            # Navigates shortly after the load event, i.e. after page.goto() returns.
            script = 'onload = () => setTimeout(() => { location.href = "/status/418"; }, 50);'
            self._html(
                200, f"<!doctype html><title>start</title><script>{script}</script>".encode()
            )
        elif path in HANDLER_NAVIGATIONS:
            listener, target = HANDLER_NAVIGATIONS[path]
            script = f"{listener}() => {{ location.href = {target}; }});"
            self._html(
                200,
                f"<!doctype html><title>Kept Document</title><script>{script}</script>".encode(),
            )
        elif path == "/slow-stages":
            self._html(200, SLOW_STAGES_PAGE)
        elif path in ("/slow-script", "/slow-image"):
            time.sleep(SLOW_RESOURCE_SECONDS)
            ctype = "text/javascript" if path == "/slow-script" else "image/gif"
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif path in ("/status/204", "/status/205"):
            self.send_response(int(path[-3:]))
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif path == "/status/418":
            self._html(418, b"<!doctype html><title>Teapot Fixture</title>")
        elif path in REDIRECTS:
            self.send_response(302)
            self.send_header("Location", REDIRECTS[path])
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif path == "/status/404":
            self._html(404, b"<!doctype html><title>Not Found Fixture</title>")
        elif path == "/status/500":
            self._html(500, b"<!doctype html><title>Server Error Fixture</title>")
        elif path == "/malformed-response":
            self.wfile.write(MALFORMED_RESPONSE)
            self.close_connection = True
        elif path == "/slow":
            time.sleep(SLOW_RESPONSE_SECONDS)
            self._html(200, b"<!doctype html><title>Slow</title>")
        else:
            super().do_GET()

    def _html(self, status: int, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@dataclass(frozen=True)
class LocalServer:
    host: str
    port: int

    @property
    def base_url(self) -> str:
        return f"http://{self.host}:{self.port}"

    def url(self, path: str) -> str:
        return f"{self.base_url}/{path.lstrip('/')}"


@pytest.fixture(scope="session")
def local_server() -> Iterator[LocalServer]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), FixtureHandler)
    server.daemon_threads = True
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield LocalServer("127.0.0.1", server.server_address[1])
    finally:
        server.shutdown()
        server.server_close()


@pytest.fixture(scope="session")
def browser_ready() -> None:
    """Skip browser tests when Chromium cannot be launched in this environment."""
    import os

    from playwright.sync_api import Error as PlaywrightError
    from playwright.sync_api import sync_playwright

    from creepy_crawley.crawler import CHROMIUM_PATH_ENV

    try:
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(
                executable_path=os.environ.get(CHROMIUM_PATH_ENV) or None
            )
            browser.close()
    except PlaywrightError as exc:
        message = f"Chromium is not available: {str(exc).splitlines()[0]}"
        if os.environ.get("CREEPY_CRAWLEY_REQUIRE_BROWSER") == "1":
            pytest.fail(message)  # CI must not silently skip browser tests
        pytest.skip(message)


@pytest.fixture
def test_config() -> CrawlConfig:
    return CrawlConfig(policy=LOOPBACK_TEST_POLICY, timeout_ms=10_000)
