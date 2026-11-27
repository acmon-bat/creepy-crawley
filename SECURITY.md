# Security policy

## Reporting a vulnerability

Please **do not** open a public issue for security problems. Use GitHub's private
vulnerability reporting for this repository instead: the **Security** tab, then
**Report a vulnerability**.

Useful details: the affected version or commit, your operating system and Python version,
steps to reproduce, and the impact you observed. A minimal test case, ideally a pytest test
in the style of `tests/test_http_exchange.py`, is very welcome.

This is a small research project maintained in spare time, so there is no guaranteed
response time. Reports will be acknowledged, fixed in a reasonable timeframe where
possible, and credited in the changelog unless you prefer otherwise.

## Scope

In scope:

- ways for a measured website to make the crawler connect to loopback, private,
  link-local or otherwise non-public destinations;
- bypasses of the network guard (connections that avoid the proxy or its checks);
- cross-host request or response confusion in the guard;
- results that misattribute content or errors to a website.

Known limitations that are already documented in
[docs/threat-model.md](docs/threat-model.md#residual-risks-and-limitations) are not
vulnerabilities in themselves, but reports showing a practical impact are still welcome.

## Supported versions

Only the latest release receives security fixes. Security behaviour has been validated
with Playwright 1.63.0 and Chromium 157.0.8103.78 (the versions pinned for CI in
`.github/ci-constraints.txt`). Reports about other versions are welcome, but say which
versions you used.
