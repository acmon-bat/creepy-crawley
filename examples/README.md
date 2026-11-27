# Sample evidence output

These files are **real output** from Creepy Crawley v0.1.0 (Playwright 1.63.0, Chromium
157.0.8103.78, Linux), captured against the local test fixtures in `tests/fixtures/`, not
hand-written. They were regenerated after the CC-05 to CC-08 fixes.

| File | Scenario | Outcome |
|---|---|---|
| `local-fixture-blocked-subresources.json` | A page that embeds an image from `10.255.255.1` and calls `fetch()` to `192.168.0.1` | `success`: the page loaded; both private-network requests are listed in `blocked_requests` |
| `local-fixture-blocked-redirect.json` | A page that redirects to the cloud metadata address `169.254.169.254` | `blocked`: the guard refused the redirect hop |

How they were produced: the integration-test fixture server was started on `127.0.0.1`
and the crawler was run with `TargetPolicy(allow_loopback=True)`, the **test-only**
policy that lets the browser reach a local server. The command-line tool cannot do this:
it refuses loopback and private targets. Ports and timestamps therefore reflect the test
run.

To capture equivalent output for a public site on your own machine:

```bash
creepy-crawley https://example.com --output-dir output
```

`tests/test_examples.py` checks that these samples still match the structure the
current code produces, so they cannot silently drift from the real schema.
