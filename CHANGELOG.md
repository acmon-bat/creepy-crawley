# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[semantic versioning](https://semver.org/).

## [0.1.0] - Unreleased

First public release: a safety-hardened, single-page measurement crawler.

### Added

- `creepy-crawley URL` CLI: one headless Chromium visit, with JSON evidence output
  (`visit`, plus reserved `observations` and `findings` sections).
- Destination policy: only `http`/`https`; refuses loopback, private, link-local,
  multicast, reserved and other non-global addresses, including numeric encodings and IPv4
  embedded in IPv6; fails closed on DNS errors.
- Network guard: a local filtering proxy through which supported browser TCP traffic is routed,
  with per-connection DNS resolution and IP pinning, covering redirect hops, subresources
  and WebSockets.
- WebRTC UDP restriction, service-worker blocking and refusal of downloads.
- Unit, protocol and real-Chromium integration tests; CI on Python 3.11 and 3.13.
- Documentation: README, architecture, roadmap, threat model, security policy, examples.

### Changed

- `http_status` and `final_url` now describe the same document: the final main-frame
  response, after HTTP redirects and script-initiated navigations (CC-07).
- A visit is `success` only if the final main-frame document was produced and reached the
  `wait_until` condition; a failed later navigation makes the visit unsuccessful (CC-05,
  CC-09).
- Every wait the crawler makes while following script navigations is capped at the time
  remaining before `--timeout`; the 250 ms observation window is shortened when less time
  remains.
- CI and `scripts/setup-dev.sh` pin Playwright 1.63.0 (Chromium 153.0.8010.12) through
  `.github/ci-constraints.txt`; CI records versions and fails on a mismatch (CC-08).

### Security

These findings were identified during pre-release review and fixed before release. Details,
evidence and regression tests are in `docs/threat-model.md` (security review log).

- CC-01: plain-HTTP connection reuse could let a hostile server receive a later request
  meant for another host. Case study: `docs/security-case-study-http-connection-reuse.md`.
- CC-05: the guard answered oversized or malformed plain-HTTP requests with its own
  `431`/`400` responses, and a failed script navigation could be recorded as a successful
  visit attributed to the destination. Rejected requests are now closed without a response.
- CC-06: the 64 KiB request-head limit could be bypassed when the whole head arrived in
  one read.
- CC-07: `http_status` and `final_url` could come from different documents.
- CC-08: CI initially used a different browser configuration from the development evidence.
  CI now enforces Python, Playwright and Chromium versions; the expected Chromium
  version was corrected after independent maintainer validation.
- CC-09: success could be reported before a script-navigated final document reached the
  `wait_until` condition.
- CC-10: a page navigating itself to a 204/205 URL was reported as a failed visit,
  although the page was still displayed. 204/205 never become the final document.
