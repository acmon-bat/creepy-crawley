# Threat model

> **Status:** v0.1.0. Part 1 describes the research scope for the whole project; most of
> the analysis it mentions is not implemented yet. Part 2 describes the crawler as it
> exists today. It will be expanded as collection and detection features are added.

This document covers two things:

1. the **privacy threats Creepy Crawley investigates** on the web and in email; and
2. the **risks of running Creepy Crawley itself**, and the controls and limitations of its
   safety measures.

## Part 1: privacy threats under investigation

### Threats

| Threat | Description |
|---|---|
| Third-party tracking infrastructure | Scripts, pixels and endpoints operated by parties other than the visited site that can observe visits across many sites |
| Cookie-based tracking | Persistent identifiers stored in cookies (first- or third-party) and sent back on later requests |
| Cross-site identifier transmission | The same identifier value appearing in requests from different sites to the same party |
| Browser fingerprinting | Combining browser and device characteristics (canvas, WebGL, fonts, audio, navigator properties...) into a quasi-identifier |
| Redirect-based tracking | Bounce or link-decoration redirects that pass identifiers through intermediate tracking domains |
| Email tracking pixels | Remote images whose retrieval reveals that, when and where an email was opened |
| Collection and correlation | Aggregating the above to build profiles of browsing behaviour |

### What the project can observe

In v0.1.0 the crawler records only the visit itself (URLs, status, timing, browser) and
the connections its network guard refused. The planned capabilities are:

- network traffic produced by the instrumented browser: requests, responses, redirects
  (milestone 2);
- cookies available through browser instrumentation (milestone 3);
- selected JavaScript API activity (milestone 7);
- email HTML and URL structures (milestone 10);
- matches against external tracker intelligence, with their source and version
  (milestone 6).

### What it cannot reliably establish

- The identity of a real visitor (the crawler uses a fresh, synthetic profile).
- Whether a company actually uses an identifier to build a profile.
- Server-side data sharing that is invisible to the browser.
- Tracking performed outside the instrumented environment (other devices, apps, logged-in
  sessions, server-to-server integrations).
- Fingerprinting that uses techniques we have not instrumented.
- The precise purpose of every third-party request.

### Important sources of false positives

| Pattern | Why it may not be tracking |
|---|---|
| Analytics and measurement | May be aggregate and first-party configured; still worth reporting, but not proof of cross-site profiling |
| Payment infrastructure | Fraud prevention legitimately collects device signals |
| Content delivery networks | Third-party hostnames that only serve static assets |
| Embedded media and widgets | Video, maps and fonts load from third parties for functional reasons |
| Ordinary browser API use | Canvas, WebGL and `navigator` are used for rendering, feature detection and accessibility |
| Long URL parameters | Cache-busters, session state, signed URLs and CSRF tokens look like identifiers |

**Reporting rule:** findings describe what was observed and how confident the inference
is. They never present inferred behaviour as proven malicious activity.

### Measurement validity

Results describe one automated browser, at one time, from one network location, with no
consent interaction. Sites may behave differently for real users, other regions,
logged-in sessions or after consent banners are accepted or rejected. Headless and
automated browsers can be detected by sites; Creepy Crawley does **not** try to evade
bot detection, so some sites may serve different content to it.

## Part 2: risks of running the crawler

### Assets to protect

- Services reachable from the machine running the crawler: localhost services, the home
  or office LAN, router admin pages, cloud metadata endpoints (`169.254.169.254`),
  internal corporate hosts.
- The operator's own data: browser profiles, credentials, files.
- The integrity and confidentiality of crawl results.

### Adversary

A website being measured (or anything it redirects to or embeds) that tries to make the
crawler's browser connect to non-public destinations: server-side request forgery (SSRF)
through the browser, possibly using DNS rebinding.

### How to read this section

- **Tested**: an automated test (named) or a recorded experiment demonstrates the behaviour.
- **Implemented, untested**: the code exists, but nothing demonstrates its effect.
- **Assumption**: we rely on Chromium or Playwright behaving as documented.
- **Residual risk**: known gaps that are not mitigated.

### Controls and their evidence

| Control | Status | Evidence / notes |
|---|---|---|
| Scheme allow-list (`http`, `https` only) | Tested | `test_rejects_malformed_urls` (`file:`, `data:`, `javascript:`, `chrome:`, `ftp:`) |
| Embedded credentials refused | Tested | `test_rejects_malformed_urls` |
| Non-public address classification: loopback, private, link-local, unspecified, multicast, reserved, CGNAT, documentation | Tested (unit) | `test_rejects_non_public_destinations` |
| Embedded IPv4 checked: IPv4-mapped, 6to4, Teredo, NAT64 well-known prefix | Tested (unit) | `test_rejects_non_public_destinations` |
| Legacy numeric IPv4 forms (`2130706433`, `0x7f.1`, `127.1`, octal) | Tested (unit, and decimal form in Chromium) | `test_legacy_numeric_ipv4_forms_are_recognised`, `test_redirects_to_encoded_non_public_addresses_are_blocked` |
| A hostname is refused if *any* DNS answer is non-public | Tested | `test_rejects_if_any_resolved_address_is_private`, `test_connect_checks_dns_answers` |
| DNS failure fails closed | Tested | `test_resolution_failure_fails_closed` |
| Browser TCP traffic is routed through the guard (Chromium proxy settings) | Tested for navigations, redirect hops, images, `fetch` and WebSockets (HTTPS and plain) only; other traffic types are untested | `tests/test_crawler.py`, `tests/test_boundaries.py` |
| Chromium does not resolve hostnames itself; the guard is the only resolver for proxied traffic | Tested (a hostname that exists only in the guard's resolver loads) | `test_hostnames_reach_the_guard_unresolved` |
| DNS pinning: the guard connects to the address it checked; rebinding after validation is refused | Tested | `test_connect_tunnels_to_the_checked_address`, `test_dns_rebinding_after_validation_is_blocked` |
| Loopback not exempt from the proxy (`<-loopback>`) | Tested | `test_loopback_traffic_is_not_exempt_from_the_guard` |
| Link-local (metadata) not exempt from the proxy | Tested | `redirect-metadata` case |
| Redirect hops re-checked | Tested (private, link-local, HTTPS, IPv6 ULA/link-local, IPv4-mapped, decimal) | `test_redirect_to_non_public_destination_is_blocked`, `test_redirects_to_encoded_non_public_addresses_are_blocked` |
| WebRTC sends no UDP outside the proxy | Tested with control (without the flag, Chromium sends STUN UDP directly) | `test_webrtc_does_not_send_udp_outside_the_proxy` |
| WebTransport (QUIC/UDP) sends no UDP outside the proxy | Tested with control (without the proxy configuration, QUIC packets are sent) | `test_webtransport_does_not_send_quic_outside_the_proxy` |
| Plain HTTP: exactly one exchange per connection; further client bytes refused; final response forced to `Connection: close`; interim responses parsed; malformed, oversized, folded, bare-CR/LF, unsolicited `101`, chunked/ambiguous requests and plain-HTTP upgrades refused | Tested | `tests/test_http_exchange.py` (regression for finding CC-01) |
| Guard never answers a plain-HTTP request with an HTTP response of its own; refused, failed, malformed, oversized or unsupported requests are closed and recorded in `guard.failures`. *An earlier version of this table claimed this while the guard still sent `400`/`431` (CC-05).* CONNECT negotiation still uses `403`/`502` | Tested | `test_rejected_requests_are_closed_without_a_synthetic_response`, `test_plain_http_to_blocked_destination_is_closed_without_response`, `test_upstream_connection_failure_is_recorded_not_fabricated`, `test_oversized_head_is_not_forwarded` |
| Request-head limit: at most 64 KiB (request line, headers and terminator), enforced however the bytes are split; reads capped, so buffering is bounded (CC-06) | Tested (boundary, boundary + 1, split and single-read cases) | `tests/test_request_head_limit.py` |
| Guard errors not recorded as successful visits, including when the failure happens in a **later** main-frame navigation started by script (CC-05) | Tested for refused, failed (HTTP and HTTPS), malformed and oversized cases, and for script navigations | `test_connection_refused_is_a_navigation_error`, `test_https_connect_failure_is_a_navigation_error`, `test_response_rejected_by_guard_is_not_a_success`, `test_regression_oversized_script_navigation_is_not_a_successful_visit`, `test_script_navigation_to_private_address_is_blocked_not_successful` |
| `http_status` and `final_url` come from the same final main-frame response; redirects and script navigations followed; subresource statuses and failures ignored (CC-07) | Tested | `test_status_and_url_come_from_the_final_document`, `test_subresource_statuses_are_not_reported_as_http_status`, `test_http_redirect_reports_final_hop`, `test_failed_subresources_do_not_fail_the_visit` |
| CI enforces the Python version (matrix), the Playwright pin (1.63.0) and the Chromium version of the browser it actually launches (153.0.8010.12), and fails on any mismatch (CC-08) | Implemented; check script run locally, including two deliberate-mismatch cases that failed as intended; **successfully validated on GitHub Actions** | `.github/ci-constraints.txt`, "Record and enforce tool versions" step in `.github/workflows/ci.yml` |
| A script-navigated final document must commit and reach `wait_until` before success is reported (CC-09) | Tested (real Chromium), including a timeout case | `tests/test_navigation_settling.py` |
| A 204/205 navigation is never reported as the final document; a 204/205-only visit is a `navigation_error` with no URL, status or title (CC-10) | Tested (real Chromium) for direct and script-initiated 204 and 205 | `tests/test_navigation_settling.py` |
| IPv6 destination loads through the guard | Implemented; passed in maintainer validation; **skipped where IPv6 is unavailable** (including the development sandbox) | `test_ipv6_destination_is_proxied_and_loads` |
| Service-worker registration blocked | Tested (no registration exists); mechanism is Playwright replacing `register()` in page JavaScript | `test_service_workers_are_blocked` |
| Downloads refused, fresh non-persistent profile per visit | Implemented, untested | `accept_downloads=False`, new context per visit |
| Loopback only via the test policy; no CLI option | Tested for the CLI; **not enforced** for Python API callers | `test_no_cli_option_enables_loopback` |
| Browser, context and guard always closed | Tested (crash injected during navigation) | `test_browser_and_guard_are_closed_after_unexpected_error` |
| DNS prefetching disabled | Implemented, untested (`--dns-prefetch-disable`); hostname handling is covered by the test above | |
| Chromium background services (updates, Safe Browsing) make no direct connections | Assumption: Playwright disables background networking by default, and anything that does use the network should go through the proxy | |
| QUIC/HTTP3 for ordinary page loads is not used with an HTTP proxy | Assumption, partly supported by the WebTransport test | |

### Residual risks and limitations

These controls **reduce** risk. They are not a complete SSRF defence or a network
isolation boundary.

1. **Traffic outside the proxy is unprotected.** HTTP(S), WebSockets, WebRTC and
   WebTransport were tested. Other browser features that ignore proxy settings, future
   Chromium changes or browser bugs could open direct connections.
2. **Public addresses that reach private infrastructure are not detected.** Examples:
   hairpin NAT to your own public address, cloud provider services on public ranges, and
   network-specific NAT64 prefixes. Only the NAT64 *well-known* prefix `64:ff9b::/96` is
   recognised.
3. **NAT64 environments fail closed.** Python classifies `64:ff9b::/96` as reserved, so on
   IPv6-only networks using DNS64/NAT64, sites reached through NAT64 are refused even when
   the embedded IPv4 address is public.
4. **Address classification depends on Python's `ipaddress` data.** Some range
   classifications changed in Python security releases. The suite passes on Python 3.11.18
   and 3.13.18; use current patch releases.
5. **The loopback test policy is a public Python field.** `TargetPolicy(allow_loopback=True)`
   is test-only by convention and documentation, not by enforcement.
6. **Service-worker blocking happens in page JavaScript.** A page that recovers the
   original `register()` might register a worker. Its network traffic would still go
   through the guard.
7. **Local proxy exposure.** While a crawl runs, the guard listens on `127.0.0.1` without
   authentication. Other local processes could use it for policy-permitted destinations.
8. **Navigation following is time-bounded.** Script navigations are followed if they start
   before `page.goto()` returns or within 250 ms afterwards (less if the visit timeout
   runs out first: every fixed wait is capped at the remaining time, tested in
   `tests/test_settle_deadline.py`); later navigations are not observed. A page that keeps navigating ends as a `timeout`. URL changes made with
   `history.pushState` are not reflected in `final_url`. After a followed navigation's
   document reaches the wait condition, only 50 ms (or the remaining time, if less) is
   allowed for a further immediate navigation. The 204/205 behaviour (CC-10) relies on Chromium not committing such
   navigations, observed with Chromium 157.0.8103.78.
9. **Browser-specific validation.** Development evidence reported Playwright 1.63.0
   and Chromium 157.0.8103.78. The maintainer independently passed all 217 local
   tests and the separate live test with Playwright 1.63.0 and bundled Chromium
   153.0.8010.12. Other configurations may behave differently (for example around
   proxy handling or UDP); these tests do not prove comprehensive network isolation.
10. **Resource limits.** One thread per connection, with no cap; a 60-second idle timeout,
   which can also cut off long-polling connections; any port on a public address is
   allowed (Chromium blocks known-unsafe ports itself).
11. **Strict HTTP parsing may break unusual servers.** Responses with bare-LF line endings,
   obsolete header folding or more than 16 interim responses are refused. Request heads
   over 64 KiB (for example very long URLs or very large cookies) are refused, and the
   navigation or request fails.
12. **Upstream proxies are not supported.** The guard connects directly.
13. **Resolution failures fail closed.** Hosts the local resolver cannot resolve are refused.
14. **Browser exploitation is out of scope.** Keep Playwright/Chromium updated, run as an
    unprivileged user, and for untrusted targets use a disposable VM or container whose
    firewall blocks private ranges. That is the robust defence; the application-level
    checks are defence in depth.

### Security review log

| ID | Finding | Status |
|---|---|---|
| CC-01 | **Plain-HTTP connection reuse.** The guard rewrote only the first response head to `Connection: close`. With an interim `1xx` response first, a hostile server could keep the connection alive and receive a later request written to the same proxy connection, possibly for another host and carrying its cookies. | **Fixed before release.** `tests/test_http_exchange.py` failed against the vulnerable implementation (16 of 24 tests, including the original-attack regression) and passes against the fix. Exploitation through Chromium 157 was not reproduced in three attempts; the fix does not depend on browser behaviour. |
| CC-02 | **Redirect hops bypassed Playwright `route()` interception** (found during design). | **Fixed by design:** browser TCP traffic is routed through the filtering proxy, which checks each redirect hop. Covered by the redirect tests. |
| CC-03 | **WebRTC can send UDP directly**, bypassing the proxy, without the policy flag. | **Mitigated** by `--force-webrtc-ip-handling-policy=disable_non_proxied_udp`; tested with a control run. |
| CC-04 | **A guard-generated HTTP 502** was recorded as a successful visit with status 502 (found during development). | **Fixed:** failed plain-HTTP connections are closed without a response. Tested. |
| CC-05 | **Guard-generated responses recorded as site content.** The guard still answered oversized request heads with `431` and malformed or unsupported plain-HTTP requests with `400`. A page that navigated itself by script to a ~200 KB URL was recorded as `success`, with that URL as `final_url`, `http_status` 200 from the first document and an empty title; the destination never received the request. The crawler also took `outcome` from `page.goto()` alone, so any later main-frame failure was ignored. Found while preparing the v0.1.0 review bundle (probe 34). This also made the earlier "never fabricates" claim in this document inaccurate. | **Fixed before release.** All rejected plain-HTTP requests are closed without a response (destination named in `guard.failures` where it can be read from the request line). The crawler records main-frame navigation requests, responses and failures, and decides the outcome from the last one. Regression tests: `test_regression_oversized_script_navigation_is_not_a_successful_visit`, `test_script_navigation_to_private_address_is_blocked_not_successful`, `test_rejected_requests_are_closed_without_a_synthetic_response`; all failed against the pre-fix code and pass after the fix. |
| CC-06 | **Request-head limit not strictly enforced.** `_read_head` checked the 64 KiB limit only while the terminator had not arrived; a ~65 KB head arriving in one read was forwarded (probe 33). | **Fixed before release.** Reads are capped so the buffer never exceeds the limit; the head (request line, headers, terminator) must fit within it; body bytes do not count. `tests/test_request_head_limit.py`: 7 of 12 tests failed against the pre-fix code (the 5 that passed check accepted cases); all 12 pass after the fix. |
| CC-07 | **`http_status` and `final_url` could describe different documents.** `http_status` came from the `page.goto()` response and `final_url` from `page.url`, so after a script navigation the status of one document was paired with the URL of another (probe 34). | **Fixed before release.** Both come from the final main-frame response. `test_status_and_url_come_from_the_final_document` (200 → script navigation → 418, during and after load) failed against the pre-fix code and passes after the fix. |
| CC-08 | **CI tested a different browser build from the evidence.** `pyproject.toml` allows `playwright>=1.49,<2`, and CI installed it without constraints, resolving Playwright 1.65.2 instead of the 1.63.0 / Chromium 157.0.8103.78 reported in the development security evidence. | **Fixed before release and validated on GitHub Actions.** `.github/ci-constraints.txt` pins Playwright 1.63.0 for CI and `scripts/setup-dev.sh`; CI enforces the Python, Playwright and Chromium versions and fails on any mismatch (initially only the Playwright version was enforced, and the Day 2 report overstated this; corrected in the final Day 2 review). Shown by `pip --dry-run` resolving 1.65.2 without the constraints file and 1.63.0 with it. On 27 November 2026 the maintainer found that Playwright 1.63.0 actually bundles Chromium 153.0.8010.12 (build 1243), passed all 217 local tests and the separate live test, and corrected the CI expectation. Historical development evidence retains its reported version. |
| CC-09 | **Success reported before the final document reached `wait_until`.** If a page navigated synchronously inside the handler for the very event `page.goto()` waited for (`DOMContentLoaded` or `load`), `goto()` returned for the first page while the second navigation was already under way; the crawler counted that navigation as already seen and reported success as soon as its response arrived. Observed: title `"B initial"` instead of `"B loaded"` for 2 of 8 timing/`wait_until` combinations. Found in the final Day 2 review. | **Fixed before release.** The navigation `goto()` waited for is identified from its returned response. Any other final navigation must commit (main-frame `framenavigated`) and then reach `wait_until`, bounded by the visit timeout. Before the commit, the page's load state still belongs to the previous document, so waiting earlier would return too soon. `tests/test_navigation_settling.py`: the two premature combinations and the timeout case failed before the fix and pass after it; all 8 probe combinations pass. |
| CC-10 | **Script navigations to 204/205 reported as failed visits.** Chromium answers such a navigation with a response event, then `net::ERR_ABORTED`, and keeps the previous document. The crawler treated the abort as a failed final navigation and reported `navigation_error`, although the page was still displayed. 204/205 behaviour had been listed as untested. | **Fixed before release.** A 204/205 navigation never becomes the final document. With no other document it is a `navigation_error` ("no document was loaded"); otherwise the displayed page is the final document. Four tests (direct and script-initiated, 204 and 205) failed before the fix and pass after it. |

### Data handling

- Results contain URLs, page titles and timings; later milestones will add requests and
  cookies, which can include identifiers. Treat `output/` as potentially sensitive.
- `output/` is git-ignored except for `.gitkeep`. Do not commit crawl results to a public
  repository without reviewing them.
- The crawler does not log in, so it should not collect account data; it may still
  receive identifiers assigned to the synthetic browser profile.

### Responsible measurement

- Crawl sequentially with reasonable timeouts; do not overload sites.
- Do not crawl sites you do not have a legitimate research reason to measure.
- Do not attempt to bypass access controls, paywalls, CAPTCHAs or bot detection.
