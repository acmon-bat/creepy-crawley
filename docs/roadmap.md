# Roadmap

The roadmap is an ordered set of **milestones**, not deadlines. Related milestones may be
delivered together. Each milestone is complete only when it is tested and documented.

| # | Milestone | Status |
|---|---|---|
| 1 | Project foundation and first Playwright crawler | ✅ Complete; v0.1.0 validated and approved by the maintainer |
| 2 | HTTP request, response and redirect collection | Planned |
| 3 | Cookie collection and structured evidence storage | Planned |
| 4 | First-party/third-party classification and multi-site crawling | Planned |
| 5 | Cross-site identifier candidate detection | Planned |
| 6 | DuckDuckGo Tracker Radar integration | Planned |
| 7 | Browser fingerprinting instrumentation | Planned |
| 8 | Combined detection engine and confidence scoring | Planned |
| 9 | HTML/JSON reporting and threat-model documentation | Planned |
| 10 | Independent email tracker analyser | Planned |
| 11 | Testing, validation and comparison with Ghostery and Blacklight | Planned |
| 12 | Controlled research study, findings write-up and initial release | Planned |
| — | uBlock Origin filter-list integration | Optional extension |

## Milestone 1: foundation (v0.1.0, unreleased)

Delivered:

- Python package (`src/` layout, Python 3.11+), Apache-2.0 licence.
- CLI: `creepy-crawley URL` / `python -m creepy_crawley URL`.
- One controlled Chromium visit recording requested URL, final URL, title, HTTP status,
  UTC timestamp, navigation duration and browser name/version.
- JSON output with reserved `visit`, `observations` and `findings` sections, plus real
  sample output in `examples/`.
- Safety: scheme and destination validation; a filtering proxy that applies the policy to
  supported browser TCP traffic, with DNS pinning (an application-level defence, not
  network isolation); hardened plain-HTTP handling; no guard-generated responses for plain
  HTTP; a strict request-head limit; final-document attribution of `http_status` and
  `final_url`; WebRTC and WebTransport UDP restrictions (tested cases only); service
  workers blocked; CI pinned to the evidence browser build (findings CC-01 and CC-05 to
  CC-08 fixed).
- Unit, protocol and real-Chromium integration tests; GitHub Actions CI on Python 3.11
  and 3.13.
- README (including the AI-assistance statement), architecture, roadmap, threat model,
  security policy and changelog.

Remaining for sign-off: the maintainer runs the live smoke test (`pytest -m network`) and
a real-site crawl on a Linux machine, and CI passes on GitHub.

## Milestone 2: requests, responses and redirects

- Record every request/response as an observation (URL, method, resource type, initiator
  frame, status, selected headers, timing, redirect chain links).
- Decide which headers to keep, minimising sensitive data (for example drop
  `Authorization`, keep `Set-Cookie` names only until milestone 3).
- Record blocked and failed requests as observations rather than only in `visit`.

## Milestone 3: cookies and evidence storage

- Collect cookies from the browser context and `Set-Cookie`/`Cookie` headers.
- Link cookie observations to the requests that set or sent them.
- Settle the on-disk evidence format (one JSON file per visit plus a crawl manifest).

## Milestone 4: party classification and multi-site crawling

- Registrable domain via a maintained Public Suffix List library (with a pinned,
  reproducible snapshot rather than fetching at runtime).
- First-party/third-party relationship per request; ownership kept separate (from
  Tracker Radar entity data in milestone 6).
- Crawl a list of sites sequentially with polite delays and per-site isolation.

## Milestones 5–12

See the table above. Details will be planned when each milestone starts, informed by the
results of the previous one. Before milestone 6, review the Tracker Radar repositories
(`tracker-radar`, `tracker-radar-detector`, `tracker-radar-collector`) and their licence
and attribution requirements.
