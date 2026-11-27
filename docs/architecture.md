# Architecture

This document describes the current structure of Creepy Crawley and how it is expected to
grow. Modules are added only when a milestone needs them.

## Goals

1. Keep **collection**, **evidence**, **classification**, **detection**, **intelligence**,
   **reporting** and **email analysis** as independent responsibilities.
2. Make every finding traceable to the observations that support it.
3. Keep the browser behaving like an ordinary Chromium so measurements are representative.
4. Prefer small, typed, testable modules over a framework.

## Current modules (v0.1.0)

```text
            ┌────────────┐
  argv ───▶ │  cli.py    │  argument parsing, exit codes, user messages
            └─────┬──────┘
                  │ validate_url()          ┌──────────────┐
                  ├───────────────────────▶ │  safety.py   │  URL & destination policy
                  │ crawl()                 └──────▲───────┘
            ┌─────▼──────┐                         │ check_destination()
            │ crawler.py │ ── proxy ──▶ ┌──────────┴───────┐ ──▶ public internet
            │ (Playwright│              │ network_guard.py │
            │  Chromium) │ ◀─────────── │ filtering proxy  │
            └─────┬──────┘              └──────────────────┘
                  │ CrawlResult
            ┌─────▼──────┐     ┌────────────┐
            │ models.py  │ ──▶ │ output.py  │ ──▶ output/<host>_<timestamp>.json
            └────────────┘     └────────────┘
```

| Module | Responsibility | Depends on |
|---|---|---|
| `cli.py` | Parse arguments, call the crawler, write output, map outcomes to exit codes | crawler, output, safety |
| `crawler.py` | Launch Chromium, create a fresh context, navigate, measure, close everything | Playwright, network_guard, safety, models |
| `network_guard.py` | Local HTTP/CONNECT proxy; checks and pins every outbound connection | safety |
| `safety.py` | Pure validation of URLs, hosts and IP addresses; no I/O except DNS | stdlib only |
| `models.py` | Immutable dataclasses and the JSON shape | stdlib only |
| `output.py` | Serialisation and collision-free filenames | models |

### Why a filtering proxy?

Playwright's `route()` interception only sees the first request in a redirect chain:
Chromium follows redirects internally, so `https://public.example/ → http://10.0.0.1/`
would never reach a route handler (this was verified during development). Interception
also does not see all WebSocket or service-worker traffic.

Launching Chromium with `--proxy-server` pointing at `network_guard` routes the browser's
supported TCP traffic through one enforcement point. Navigations, redirect hops,
subresources, `fetch` and WebSockets have been shown to go through it; other traffic types
have not been tested. This is an application-level defence, not a substitute for
operating-system or container-level network isolation. The proxy:

- receives `CONNECT host:port` for HTTPS and WebSockets and tunnels bytes without
  decrypting them (TLS stays end-to-end);
- receives absolute-form requests for plain HTTP and performs **exactly one exchange per
  connection**: one request, whose body must have an unambiguous `Content-Length`
  (chunked and upgrade requests are refused, because Chromium does not send them here),
  then one response. Every response head, including interim `1xx` heads, is parsed and
  stripped of hop-by-hop headers, and the final head is forced to `Connection: close`.
  Any client bytes beyond the declared body, and any malformed, oversized or ambiguous
  response, end the connection without forwarding more. This prevents a hostile server
  from holding a connection open and receiving a request meant for another host
  (finding CC-01 in the threat model). The guard does not parse response body framing;
  a server that never hangs up is cut off by the idle timeout;
- resolves the hostname, rejects it if any address is non-public, and connects to the
  exact address it validated (preventing DNS rebinding between check and connect);
- never answers a plain-HTTP request with an HTTP response of its own, because the browser
  would display it as the destination's page (finding CC-05). Refused, failed, malformed,
  oversized or unsupported plain-HTTP requests are closed without a response. Where the
  destination can be read from the request line, it is named in the failure record.
  Only CONNECT negotiation uses proxy status codes: refused tunnels get `403` and failed
  ones `502`, which Chromium reports as tunnel errors, never as page content;
- limits each request head (request line, headers and the terminating `CRLF CRLF`) to
  64 KiB. Reads are capped, so the limit holds however the bytes are split and buffering
  is bounded (finding CC-06);
- records refused connections (`visit.blocked_requests`) and connections it could not
  complete (used to explain `connection_failed` errors).

Playwright's default proxy settings include `<-loopback>` in the bypass list, which
*removes* Chromium's implicit localhost bypass; the crawler sets it explicitly too, and a
test verifies that loopback traffic is refused under the default policy.

The proxy does not modify request or response content, so later milestones can observe
traffic through Playwright's normal `request`/`response` events.

### Lifecycle and cleanup

`crawl()` nests context managers so resources are released in reverse order even when an
unexpected exception occurs: browser context → browser → Playwright driver → network
guard. A test injects a crash during navigation and asserts this order.

## Result schema

```text
CrawlResult
├── schema_version   semantic version of the JSON shape
├── tool             { name, version }
├── visit            what happened during navigation
│   ├── requested_url, final_url, title, http_status
│   ├── started_at (UTC, ISO 8601, "Z"), navigation_duration_ms
│   ├── outcome: success | timeout | blocked | navigation_error
│   ├── error: { type, message } | null
│   │     type: timeout | blocked | connection_failed | navigation_error
│   ├── browser: { name, version, headless }
│   ├── wait_until, timeout_ms
│   └── blocked_requests: [{ target, reason, method }]
├── observations     [] reserved (see below)
└── findings         [] reserved (see below)
```

`outcome = success` means the final main-frame navigation produced a response; an HTTP 404
or 500 is still a successful *measurement* of that page.

### Following the main frame to its final document

`crawler._MainFrameNavigations` listens to Playwright's `request`, `response` and
`requestfailed` events. It records only requests for which `is_navigation_request()` is
true **and** whose frame is the page's main frame, so subresources and iframes never
count. Each redirect hop is its own request.

After `page.goto()` returns (or is interrupted by a script navigation, which is not
treated as an error), `_settle()` waits `NAVIGATION_SETTLE_MS` (250 ms) for navigations
started by script. It then follows the newest main-frame navigation, within the visit's
overall timeout. Every fixed wait (the 250 ms window and 50 ms polls) is capped at the
time remaining (`_wait_within`); once the deadline passes, no further fixed wait is made:

- the last navigation failed: `navigation_error`, refined to `blocked` or
  `connection_failed` using the guard's records for that destination;
- the last navigation did not finish in time: `timeout`;
- the final document is the newest navigation that produced one. Navigations answered
  with `204`/`205` are skipped, because Chromium does not replace the document for them; if
  only such navigations exist, the result is `navigation_error` (finding CC-10);
- if that document is not the one `page.goto()` waited for (identified from the response
  `goto()` returned), the crawler waits until the main frame has **committed** it
  (`framenavigated`) and then for `wait_until`. Before the commit, Playwright's load state
  still belongs to the previous document, which may already have reached the condition
  (finding CC-09);
- otherwise: `success`, with `http_status` and `final_url` taken from that **same** final
  document's response (findings CC-05 and CC-07).

On any non-success outcome, `http_status`, `final_url` and `title` are `null`, so nothing
is attributed to a document that was not served. Known limits are listed in the threat
model (residual risk 8).

### Planned shape of observations and findings

These are design intentions, not implemented code:

```jsonc
"observations": [
  { "id": "obs-0001", "type": "request",  "url": "...", "resource_type": "script", ... },
  { "id": "obs-0002", "type": "cookie",   "name": "...", "domain": "...", ... },
  { "id": "obs-0003", "type": "api_call", "api": "HTMLCanvasElement.toDataURL", ... }
],
"findings": [
  {
    "id": "fnd-0001",
    "type": "tracker_match",
    "summary": "...",
    "confidence": "medium",
    "source": { "name": "DuckDuckGo Tracker Radar", "version": "...", "match": "domain" },
    "evidence": ["obs-0001", "obs-0002"]
  }
]
```

Rules that will apply:

- Observations are facts recorded by the instrumented browser; they contain no judgement.
- Findings are interpretations and **must** reference at least one observation id.
- Findings record the source of any external classification, the dataset version or
  retrieval date, the matching method, and disagreements between sources.
- `schema_version` minor bumps add fields; major bumps change or remove them.

## Planned modules

| Milestone | Addition | Notes |
|---|---|---|
| 2–3 | `collect/` network and cookie collectors | Attach to Playwright events; append observations |
| 3 | Evidence storage | JSON files first; a database only if analysis needs it |
| 4 | `classify/` party classification | Registrable domains via a maintained Public Suffix List library, never string matching. Technical first/third party is kept separate from company ownership. |
| 4 | Multi-site crawling | Sequential by default, with polite delays |
| 5 | `detect/identifiers.py` | Cross-site identifier candidates, with false-positive notes |
| 6 | `intel/tracker_radar.py` | Provider interface; dataset fetched by the user with attribution, never bundled |
| 7 | Browser API instrumentation | Init scripts that record (not block) selected API calls |
| 8 | Detection engine and confidence scoring | Combines providers; explains disagreements |
| 9 | `report/` HTML and JSON reports | Generated from result files only |
| 10 | `email/` analyser | Independent of the browser; shares finding and report conventions |

### UDP paths

The proxy only sees TCP. Two browser features can send UDP directly:

- **WebRTC** sends STUN over UDP unless Chromium is launched with
  `--force-webrtc-ip-handling-policy=disable_non_proxied_udp`, which the crawler does;
- **WebTransport** uses QUIC (UDP); with the proxy configured, Chromium did not send it.

Both are verified by tests that first run a control showing UDP *is* sent without the
crawler's configuration (`tests/test_boundaries.py`).

## Test strategy

| Suite | What it covers | Needs |
|---|---|---|
| `test_safety.py` | URL and address validation, DNS answer handling (fake resolvers) | nothing |
| `test_network_guard.py` | Proxy behaviour over raw sockets: CONNECT, refusals, pinning, failures | loopback |
| `test_http_exchange.py` | Plain-HTTP exchange hardening against a hostile server (CC-01 regression) | loopback |
| `test_request_head_limit.py` | Request-head limit at, just above and far above 64 KiB; single and split reads; body handling (CC-06 regression) | loopback |
| `test_settle_deadline.py` | Every fixed wait while following navigations is capped at the remaining visit deadline: fake-clock tests plus real Chromium with deliberately long waits | none / Chromium |
| `test_navigation_settling.py` | Real Chromium: final document must commit and reach `wait_until` (all four values), timeout case, 204/205 navigations (CC-09 and CC-10 regressions) | Chromium |
| `test_navigation_attribution.py` | Real Chromium: script navigations, oversized navigation, final-document status and URL, subresource independence (CC-05 and CC-07 regressions) | Chromium |
| `test_crawler.py` | Real Chromium: navigation, errors, redirects, subresources, WebSockets, service workers, cleanup | Chromium |
| `test_boundaries.py` | Real Chromium: DNS handled by the guard, rebinding, encoded addresses, IPv6, failure mapping, WebRTC/WebTransport UDP | Chromium (IPv6 test skips without IPv6) |
| `test_cli.py`, `test_models.py`, `test_output.py`, `test_examples.py` | CLI exit codes, schema, serialisation, sample output drift | nothing / Chromium |
| `test_live.py` | Real website (`example.com`); deselected by default (`pytest -m network`) | internet |

CI and `scripts/setup-dev.sh` pin Playwright with `.github/ci-constraints.txt` (1.63.0,
which downloads Chromium 153.0.8010.12), matching the maintainer-validated
configuration (finding CC-08). Earlier development evidence reported Chromium
157.0.8103.78. The package's runtime dependency stays
`playwright>=1.49,<2`.

No default test touches the public internet. Tests use `TargetPolicy(allow_loopback=True)`
to reach local fixture servers; the CLI cannot enable this.

## Engineering conventions

- Python 3.11+, src layout, standard `venv` + `pip`. No Docker, Poetry or database yet.
- Runtime dependencies: Playwright only. Each new dependency needs a stated requirement.
- Dataclasses for data, plain functions for logic, explicit dependency injection
  (for example `resolver` and `TargetPolicy`) for testability.
- The default test suite must never depend on the public internet.
