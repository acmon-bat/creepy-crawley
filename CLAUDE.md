# CLAUDE.md

Guidance for AI coding assistants working on this repository.

## Project

Creepy Crawley is an open-source web and email tracking measurement toolkit for privacy
research. Read `README.md`, `docs/architecture.md`, `docs/roadmap.md` and
`docs/threat-model.md` before making architectural changes.

## Commands

```bash
./scripts/setup-dev.sh               # create .venv, install deps and Chromium
source .venv/bin/activate
pytest                               # unit + local Chromium integration tests (no internet)
pytest -m network                    # optional live smoke test (needs internet)
python -m creepy_crawley https://example.com
```

In the Claude Code cloud environment, Chromium is pre-installed in `/opt/pw-browsers`
and Playwright browser downloads are disabled; `scripts/setup-dev.sh` detects this and
installs the matching Playwright version. Public websites are not reachable there, so
real-site crawling is verified on the maintainer's Linux machine.

## Rules

- **Never commit, push, rewrite history or change branches without explicit approval.**
  Before proposing a commit, show changed files, a summary, tests run and limitations.
- Never commit crawl outputs, credentials, virtual environments or browser binaries.
- Observed behaviour and inferred intent must stay separate. Findings must reference the
  observations that support them. Do not describe inferred behaviour as proven tracking
  or malicious activity.
- Security fixes are test-first: add a regression test, show it fails against the
  vulnerable code, then fix. Record findings in the threat-model security review log.
- Describe a protection as tested only when a named test or recorded experiment shows it.
- Do not weaken the safety controls (`safety.py`, `network_guard.py`) or add a CLI option
  that allows loopback/private targets. `TargetPolicy(allow_loopback=True)` is test-only.
- The baseline crawler must not use blocking extensions, interact with forms, log in, or
  attempt CAPTCHA or bot-detection bypasses.
- The default test suite must not depend on the public internet. Use local fixtures.
- Add a runtime dependency only for a clear requirement, and say why.
- Do not bundle or redistribute third-party datasets (e.g. Tracker Radar) without checking
  licence and attribution requirements.
- Keep modules small and responsibilities separate: collection, evidence, classification,
  detection, intelligence providers, reporting, email analysis.

## Code style

- Python 3.11+, type hints, dataclasses for data, `from __future__ import annotations`.
- Keep functions testable: inject resolvers, policies and configuration.
- Line length 100.
