# Creepy Crawley

**An open-source web tracking measurement toolkit for privacy research.**

Creepy Crawley visits websites in an instrumented, headless Chromium browser and records
what happens, so that third-party tracking behaviour can be measured, compared against
independent tracker intelligence such as
[DuckDuckGo Tracker Radar](https://github.com/duckduckgo/tracker-radar), and explained
with clear evidence and stated limitations.

> **Status: v0.1.0, an early foundation release.** It provides a single, safety-hardened
> page visit with structured JSON evidence. Network capture, cookie analysis, tracker
> classification, fingerprinting detection, HTML reporting and the email analyser are
> **not implemented yet**; see [docs/roadmap.md](docs/roadmap.md). The emphasis of this
> release is an application-level defence that makes it harder to turn the measurement
> browser against the network it runs on. It is not a substitute for operating-system or
> container-level network isolation.

## Principles

- **Observation is not accusation.** A third-party request is not automatically tracking,
  and reading a browser API is not proof of fingerprinting. Results separate what was
  *observed* from what is *inferred*, and future findings must point to their evidence.
- **Observe first, evaluate second.** No blocking extensions; traffic is recorded as an
  ordinary browser produces it, then evaluated.
- **Claims need evidence.** A safety control is described as *tested* only when an
  automated test or recorded experiment demonstrates it. Everything else is labelled as
  an assumption or a residual risk.
- **Responsible measurement.** No logins, no form submission, no checkout, no CAPTCHA or
  bot-detection bypasses, no aggressive concurrency.

## Quick start (Linux)

Requirements: Python 3.11 or newer, `git`, and about 500 MB of disk space for Chromium.

```bash
git clone https://github.com/acmon-bat/creepy-crawley.git
```

```bash
cd creepy-crawley
```

```bash
./scripts/setup-dev.sh
```

```bash
source .venv/bin/activate
```

```bash
creepy-crawley https://example.com
```

`python -m creepy_crawley https://example.com` is equivalent. If Chromium reports
missing system libraries, install them (uses `sudo` and your package manager):

```bash
python -m playwright install-deps chromium
```

<details>
<summary>Manual installation without the setup script</summary>

```bash
python3 -m venv .venv
```

```bash
.venv/bin/pip install -e ".[dev]"
```

```bash
.venv/bin/python -m playwright install chromium
```

</details>

## Output

Each visit writes one JSON file to `output/` named `<host>[_<port>]_<UTC timestamp>.json`.
These are real captured results, not hand-written examples (details in
[examples/README.md](examples/README.md)):

- [`examples/local-fixture-blocked-subresources.json`](examples/local-fixture-blocked-subresources.json):
  the page loaded; an image from `10.255.255.1` and a `fetch()` to `192.168.0.1` were refused.
- [`examples/local-fixture-blocked-redirect.json`](examples/local-fixture-blocked-redirect.json):
  a redirect to the cloud metadata address was refused.

```json
{
  "schema_version": "0.1.0",
  "tool": { "name": "creepy-crawley", "version": "0.1.0" },
  "visit": {
    "requested_url": "http://127.0.0.1:36289/redirect-metadata",
    "final_url": null,
    "title": null,
    "http_status": null,
    "started_at": "2026-11-25T17:50:45.023Z",
    "navigation_duration_ms": 12,
    "outcome": "blocked",
    "browser": { "name": "chromium", "version": "157.0.8103.78", "headless": true },
    "wait_until": "networkidle",
    "timeout_ms": 30000,
    "error": {
      "type": "blocked",
      "message": "Network guard refused http://169.254.169.254/latest/meta-data/ (link_local_address)"
    },
    "blocked_requests": [
      { "target": "169.254.169.254:80", "reason": "link_local_address", "method": "GET" }
    ]
  },
  "observations": [],
  "findings": []
}
```

`observations` (requests, responses, cookies, API events) and `findings` (evidence-backed
detections) are reserved sections and are always empty in v0.1.0.

### Outcomes and exit codes

| Exit code | Meaning | JSON written? |
|---|---|---|
| `0` | Page loaded (any HTTP status, including 4xx/5xx) | Yes |
| `1` | Navigation failed: `timeout`, `blocked` or `navigation_error` | Yes |
| `2` | URL or arguments rejected before the browser was launched | No |
| `3` | Browser could not start, or the result could not be written | No |

`error.type` is one of `timeout`, `blocked`, `connection_failed` or `navigation_error`.

### What the visit fields mean

The crawler follows the page's **main frame** to its final document. That covers HTTP
redirects and navigations the page starts by script (for example `location.replace()`
during or shortly after loading). Subresources and iframes never affect these fields.

| Field | Meaning |
|---|---|
| `outcome` | `success` only if the **final** main-frame document was produced and reached the `--wait-until` condition (for a document `page.goto()` did not itself wait for, the crawler waits for it to commit and reach that condition). If a later navigation fails, times out or is refused by the network guard, the visit is not successful, even if an earlier document loaded. |
| `http_status` | The HTTP status of the **final main-frame document response**: after redirects (never a `3xx` hop) and after script navigations. Never `204` or `205`: Chromium does not replace the document for those, so a navigation answered with them is not the final document (see below). `null` unless `outcome` is `success`. |
| `final_url` | The URL of that same response, so `http_status` and `final_url` always describe one document. URL changes made without a new request (`history.pushState`, fragment changes) are not reflected. `null` unless `outcome` is `success`. |
| `title` | The page title after the final document loaded. `null` unless `outcome` is `success`. |
| `navigation_duration_ms` | From the start of navigation until the final main-frame response or failure, until `page.goto()` finished, or until a script-navigated final document reached the wait condition, whichever is latest. |

Script navigations are followed if they start before `page.goto()` returns, or within
250 ms afterwards (`NAVIGATION_SETTLE_MS`), shortened if less of the `--timeout` remains.
Every wait the crawler makes while following navigations is capped at the time left
before `--timeout` expires (apart from scheduling overhead and a 1 ms minimum for
Playwright's load-state wait). If the window runs out, a final document that has already
reached the wait condition is reported as a success; a navigation still in progress, or a
document that has not reached the condition, is reported as a `timeout`. A navigation that
starts later is not observed.

**`204 No Content` and `205 Reset Content`.** Chromium does not commit a main-frame
navigation answered with these statuses: the previous document stays displayed. If the
only navigation receives 204/205, no document was loaded, so the visit is a
`navigation_error` ("no document was loaded") with no URL, status or title. If a page
navigates itself to a 204/205 URL, that page remains the final document, so its own URL,
status and title are reported.

### Options

```text
creepy-crawley URL [-o OUTPUT_DIR] [-t SECONDS] [--wait-until EVENT] [--headed] [-v]
```

| Option | Default | Description |
|---|---|---|
| `-o, --output-dir` | `output` | Directory for JSON results |
| `-t, --timeout` | `30` | Navigation timeout in seconds (max 300) |
| `--wait-until` | `load` | `commit`, `domcontentloaded`, `load` or `networkidle` |
| `--headed` | off | Show the browser window (needs a display) |
| `-v, --verbose` | off | Debug logging, including refused connections |

## Security model

A page being measured, or anything it redirects to or embeds, may try to make the
crawler's browser reach services on the operator's network (SSRF via the browser).
Creepy Crawley routes supported browser TCP traffic through a local filtering proxy and validates destinations before connecting. This provides an application-level defence against requests to private or otherwise disallowed destinations, but is not a substitute for operating-system or container-level network isolation. The proxy (`src/creepy_crawley/network_guard.py`) checks each proxied
destination at connect time and connects only to the IP address it checked. Which kinds of
traffic have been shown to go through it, and which have not, is listed below and in
[docs/threat-model.md](docs/threat-model.md).

| Control | Status | Evidence |
|---|---|---|
| Only `http`/`https`; no embedded credentials | Tested | `tests/test_safety.py` |
| Refuse loopback, private, link-local, multicast, reserved, CGNAT and other non-global addresses, including numeric encodings (`2130706433`) and IPv4 embedded in IPv6 (mapped, 6to4, Teredo, NAT64) | Tested (unit) | `tests/test_safety.py` |
| Refuse a hostname if **any** DNS answer is non-public; fail closed on resolution errors | Tested | `tests/test_safety.py`, `tests/test_network_guard.py` |
| Redirect hops to private, link-local, IPv6 ULA/link-local, IPv4-mapped and decimal-encoded addresses are refused | Tested (real Chromium) | `tests/test_crawler.py`, `tests/test_boundaries.py` |
| Private subresources, `fetch()` and WebSockets are refused | Tested (real Chromium) | `tests/test_crawler.py` |
| Chromium hands hostnames to the guard unresolved; the guard re-resolves and pins the address (DNS rebinding after validation is refused) | Tested (real Chromium) | `tests/test_boundaries.py` |
| Loopback is not exempt from the proxy | Tested (real Chromium) | `test_loopback_traffic_is_not_exempt_from_the_guard` |
| WebRTC and WebTransport do not send UDP outside the proxy | Tested with control runs (UDP *is* sent without the crawler's configuration) | `tests/test_boundaries.py` |
| Plain HTTP: one request per connection; final response forced to `Connection: close`; malformed or ambiguous messages refused | Tested, including the regression test for the fixed finding below | `tests/test_http_exchange.py` |
| The guard never answers a plain-HTTP request with an HTTP response of its own: refused, malformed or oversized requests are closed and recorded (CC-05). CONNECT refusals still receive `403`/`502` negotiation replies, which Chromium reports as tunnel errors, not page content | Tested, including through real Chromium | `tests/test_network_guard.py`, `tests/test_navigation_attribution.py` |
| A failed final main-frame navigation, including a script navigation after the first document loaded, is never recorded as a successful visit (CC-05) | Tested (real Chromium) | `tests/test_navigation_attribution.py`, `tests/test_boundaries.py` |
| `http_status` and `final_url` describe the same final main-frame response; subresource statuses never used (CC-07) | Tested (real Chromium) | `tests/test_navigation_attribution.py` |
| A script-navigated final document must commit and reach `--wait-until` before success is reported (CC-09); 204/205 navigations are never reported as the final document (CC-10) | Tested (real Chromium) | `tests/test_navigation_settling.py` |
| Request heads are limited to 64 KiB (request line, headers and terminator) however the bytes are split, without unbounded buffering (CC-06) | Tested | `tests/test_request_head_limit.py` |
| Service-worker registration blocked | Tested (registration does not occur), but implemented by Playwright in page JavaScript | `test_service_workers_are_blocked` |
| Loopback access only via a test-only policy object; no CLI option | Tested for the CLI; **not enforced** for Python callers | `tests/test_cli.py` |

**What this is not.** It is not complete SSRF protection or network isolation. Known
residual risks include public addresses that route to private infrastructure (hairpin NAT,
network-specific NAT64 prefixes), browser features or Chromium bugs that bypass proxy
settings, UDP paths other than the WebRTC and WebTransport cases tested, and exploitation
of Chromium itself. For untrusted targets, run the crawler in a
disposable VM or container whose firewall blocks private ranges. See
[docs/threat-model.md](docs/threat-model.md) for the full list.

### Security fixes in this release

- **Plain-HTTP connection reuse (found in pre-release review, fixed).** The guard
  previously rewrote only the first response head to `Connection: close`. A hostile server
  could send an interim `1xx` response, keep its real response alive, hold the connection
  open, and receive a later request that the browser wrote to the same proxy connection,
  potentially for a different host and carrying that host's cookies. The guard now
  performs exactly one exchange per connection, parses every response head, and refuses
  any further client bytes. The regression test failed against the vulnerable code and
  passes against the fix. Exploitation through real Chromium was **not** reproduced in
  three attempts; the fix does not rely on browser behaviour. Full write-up:
  [docs/security-case-study-http-connection-reuse.md](docs/security-case-study-http-connection-reuse.md).
- **Guard-generated responses recorded as site content (CC-05, fixed).** The guard
  answered oversized or malformed plain-HTTP requests with its own `431`/`400` responses.
  A page that navigated itself by script to a ~200 KB URL was recorded as `success`, with
  that URL as `final_url`, although the destination never received the request. The guard
  now closes such connections without a response, and the crawler follows main-frame
  navigations to the end, so a failed final navigation makes the visit unsuccessful.
- **Request-head limit bypass (CC-06, fixed).** The 64 KiB limit was only checked while
  the end of the head had not arrived, so a ~65 KB head arriving in one read was
  forwarded. Reads are now capped so the limit holds however the bytes are split.
- **Status and URL from different documents (CC-07, fixed).** `http_status` came from the
  first response and `final_url` from the current page, so after a script navigation they
  could describe different documents. Both now come from the final main-frame response.
- **CI tested a different browser (CC-08, fixed).** CI installed the newest Playwright,
  with a newer Chromium than the build behind the security evidence. CI now pins
  Playwright 1.63.0 (bundled Chromium 153.0.8010.12) through `.github/ci-constraints.txt` and
  enforces the Python, Playwright and Chromium versions.
- **Success before the final document had loaded (CC-09, fixed).** When a page navigated
  inside its own `DOMContentLoaded` or `load` handler, the crawler could report success as
  soon as the next document's response arrived, before that document reached the
  `--wait-until` condition. It now waits for the final document to commit and reach it.
- **204/205 navigations (CC-10, fixed).** A page that navigated itself to a 204/205 URL was
  reported as a failed visit, although Chromium kept the page displayed. Such navigations
  are now never treated as the final document.

## Running the tests

```bash
pytest
```

The default suite never contacts the public internet. Browser integration tests run real
headless Chromium against a local HTTP server on `127.0.0.1` and are skipped (with a
reason) if Chromium cannot start; set `CREEPY_CRAWLEY_REQUIRE_BROWSER=1` to make that a
failure instead, as CI does. An optional live check against `example.com`:

```bash
pytest -m network
```

GitHub Actions runs the suite on Python 3.11 and 3.13 (`.github/workflows/ci.yml`), with
Playwright pinned to **1.63.0 (Chromium 153.0.8010.12)** by `.github/ci-constraints.txt`,
the configuration independently validated by the maintainer. CI **enforces** all three versions
it runs with: the Python version must match the matrix entry (`3.11.x`/`3.13.x`), the
installed Playwright must equal the pin, and the browser CI actually launches must report
the expected Chromium version recorded in the same file. Any mismatch fails the job; the
versions are also written to the job summary. `scripts/setup-dev.sh` uses the same pin. The package itself still
accepts `playwright>=1.49,<2`; other versions have not been validated.

### Independent maintainer validation

On 27 November 2026, the maintainer ran the tests on EndeavourOS Linux with
Python 3.13.18, Playwright 1.63.0 and its bundled Chromium 153.0.8010.12
(browser build 1243).

- Local suite: 217 passed, no failures or skips, one network test deselected.
- Separate public internet smoke test: one passed (example.com).
- IPv6 integration and WebRTC/WebTransport boundary regression tests passed.
- Ruff 0.17.6: lint and formatting checks passed using the commands below.

```bash
uvx ruff@0.17.6 check --no-cache --select E,F,W,B,UP,I,SIM --line-length 110 --target-version py311 src tests
uvx ruff@0.17.6 format --check --no-cache --line-length 100 --target-version py311 src tests
```

Development evidence reported Chromium 157.0.8103.78. Maintainer validation
identified that the pinned Playwright distribution actually installs Chromium
153.0.8010.12. The CI expectation was corrected accordingly; historical
examples and experiments retain their recorded browser version. GitHub Actions
validation has passed on both Python matrix versions. These results do not establish comprehensive
network isolation.

## Project layout

```text
src/creepy_crawley/
  cli.py            command-line interface and exit codes
  crawler.py        Playwright lifecycle and navigation
  network_guard.py  local egress-filtering proxy enforcing the target policy
  safety.py         URL and destination validation
  models.py         result data structures (visit / observations / findings)
  output.py         JSON serialisation and output filenames
tests/              unit tests, protocol tests and real-Chromium integration tests
examples/           real sample output
docs/               architecture, roadmap, threat model and security case study
scripts/            development environment setup
```

## Development Approach & AI Assistance

Creepy Crawley was built with AI assistance under human direction.

- **Direction and decisions.** The project owner conceived and directed Creepy Crawley,
  defined its requirements, safety constraints and privacy threat model, and oversaw
  its architectural decisions. Decisions with security, privacy or architectural
  impact are the owner's.
- **Implementation.** Code, tests and documentation were drafted with
  [**Claude Code**](https://claude.com/claude-code) (Anthropic) as the primary
  development assistant. Product, architecture and security engineering questions
  were also discussed with a separate AI assistant.
- **Review and acceptance.** The owner reviews changes, decides what is accepted,
  and performs all commits and pushes. The AI assistant does not commit.
  **The owner retains responsibility for the project and its claims.**
- **Verification over assertion.** Security controls are evaluated through automated
  tests, controlled experiments and regression testing. A
  [security case study](docs/security-case-study-http-connection-reuse.md)
  documents a vulnerability identified and corrected during development, including
  its reproducibility and limitations. The owner independently validated the
  implementation on Linux, achieving 218 passing tests across the local suite
  and public internet smoke test, including IPv6 integration and network-boundary
  regression tests. Limitations and unverified protections are documented in the
  [threat model](docs/threat-model.md).

Independent security review is welcome. Please report security issues as described
in [SECURITY.md](SECURITY.md).

## Responsible use

Creepy Crawley is intended for controlled privacy measurement and research. Crawl politely,
respect the sites you measure, and do not use it against systems you are not authorised to
test. Results can contain URLs and page metadata; `output/` is git-ignored by default.
Review results before sharing them.

## Licence

Code is licensed under the [Apache License 2.0](LICENSE). Third-party datasets used in
later milestones (for example DuckDuckGo Tracker Radar) are **not** distributed with this
project and remain under their own licences and attribution requirements.
