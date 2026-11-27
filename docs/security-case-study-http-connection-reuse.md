# Case study: plain-HTTP connection reuse in the network guard (CC-01)

**Status:** fixed before the first public release (v0.1.0). Found during pre-release review.
This write-up separates what was demonstrated from what was not.

## Context

Creepy Crawley routes supported browser TCP traffic through a local filtering proxy, the
*network guard* (`src/creepy_crawley/network_guard.py`), and validates destinations before
connecting. This provides an application-level defence against requests to private or
otherwise disallowed destinations (SSRF via the browser), but is not a substitute for
operating-system or container-level network isolation. The limits are listed in
`docs/threat-model.md`. HTTPS uses opaque `CONNECT` tunnels. Plain HTTP is forwarded
request by request, which means the guard must parse HTTP/1.1 correctly: if it gets
message boundaries wrong, bytes intended for one destination can reach another.

## The flaw

To stop the browser reusing a proxy connection for a different host, the guard rewrote
the response head to `Connection: close`. It did this only for the **first** response head
it saw. HTTP/1.1 allows interim `1xx` responses (for example `103 Early Hints`) before the
final response, so a hostile server could:

1. send `103 Early Hints`. The guard rewrote *this* head;
2. send the final `200 OK` with `Connection: keep-alive`. This head passed through unchanged;
3. never close the connection.

The guard kept relaying in both directions. If the browser then wrote another request to
that proxy connection, possibly for a different host and carrying that host's cookies, it
would be forwarded to the hostile server.

## Evidence

| What | Result |
|---|---|
| Raw-socket reproduction: hostile server sends `103`, then a keep-alive `200`, then waits; the client writes a second request for `other-host.example` with a cookie | The vulnerable guard forwarded the second request (the hostile server received `other-host.example` and the cookie) |
| Regression test `test_regression_interim_response_cannot_keep_connection_alive` | **Failed** against the saved vulnerable guard; **passes** against the fix |
| Full suite `tests/test_http_exchange.py` (24 tests) | Vulnerable guard: **16 failed, 8 passed**. Fixed guard: **24 passed** |
| End-to-end attempt through Chromium 157 (hostile page, later request to a second host) | **Not reproduced** (three attempts during development, one more in the review bundle): Chromium opened a new proxy connection each time |

**Interpretation:** the flaw was real at the proxy layer. Exploitation through this Chromium
version was not demonstrated, and the browser's connection-pool behaviour may have
prevented it. The fix does not depend on browser behaviour.

## Fix

The plain-HTTP path now performs **exactly one exchange per connection**:

- **Request:** the request head must be complete and valid before anything is forwarded.
  The body length must be unambiguous: a single numeric `Content-Length`. Chunked and
  upgrade requests are refused, because Chromium does not send them through the proxy for
  plain HTTP.
- **Further client bytes:** any client bytes beyond the declared body, whether pipelined
  or written later, are **never forwarded**, and the connection is closed.
- **Response heads:** every response head is parsed, including interim heads (at most
  16), and hop-by-hop headers are removed. The **final** head always ends with
  `Connection: close`.
- **Malformed responses:** oversized heads, obsolete line folding, bare CR/LF/NUL
  characters (which could hide an injected header), unexpected `101` responses and invalid
  status lines end the connection without relaying more.

## Method

1. The vulnerable guard was copied before any change (SHA-256 recorded in the review bundle).
2. The regression suite was written first, and confirmed to fail against that copy.
3. The fix was implemented and the suite passed; the full test suite ran on Python 3.11
   and 3.13.

## Related findings in the same area

Reviewing the fix and its evidence led to further findings, fixed before release
(details in `docs/threat-model.md`):

- **CC-05:** the guard still sent its own `431`/`400` responses, which the browser could
  show as the destination's page. The crawler also judged the outcome from the first
  navigation only.
- **CC-06:** the request-head size limit could be bypassed.
- **CC-07:** the status and URL could come from different documents.

## Lessons

- A filtering proxy is only as strong as its message-boundary handling. "One exchange per
  connection" is simpler to reason about than tracking keep-alive state correctly.
- Rewriting headers is not enough on its own. Refusing to forward any unexpected bytes is
  the control that does not depend on the other side behaving.
- A regression test only counts once it has been shown to fail against the vulnerable code.
