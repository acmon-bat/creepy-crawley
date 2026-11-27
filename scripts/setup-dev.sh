#!/usr/bin/env bash
# Create a development environment for Creepy Crawley.
#
# Usage: scripts/setup-dev.sh [--no-browser]
#
# Environment variables:
#   PYTHON                             Python interpreter to use (default: newest python3.x >= 3.11)
#   VENV_DIR                           Virtual environment directory (default: .venv)
#   CREEPY_CRAWLEY_PLAYWRIGHT_VERSION  Pin Playwright to this version (e.g. to match a
#                                      pre-installed browser)
#
# By default Playwright is pinned by .github/ci-constraints.txt, the same pin CI uses, so
# local results are produced with the same Chromium build as CI and the recorded
# security evidence.
#
# When Playwright browser downloads are disabled and browsers are pre-installed
# (PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD=1 with PLAYWRIGHT_BROWSERS_PATH set, as in the
# Claude Code cloud environment), the script installs the Playwright version that matches
# the pre-installed browsers instead of downloading Chromium.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

install_browser=1
for arg in "$@"; do
  case "$arg" in
    --no-browser) install_browser=0 ;;
    -h|--help) sed -n '2,16p' "${BASH_SOURCE[0]}"; exit 0 ;;
    *) echo "Unknown option: $arg" >&2; exit 2 ;;
  esac
done

find_python() {
  local candidate
  for candidate in ${PYTHON:-} python3.13 python3.12 python3.11 python3; do
    if command -v "$candidate" >/dev/null 2>&1 &&
       "$candidate" -c 'import sys; sys.exit(sys.version_info < (3, 11))' 2>/dev/null; then
      echo "$candidate"
      return 0
    fi
  done
  return 1
}

PY="$(find_python)" || { echo "error: Python 3.11 or newer is required" >&2; exit 1; }
VENV_DIR="${VENV_DIR:-.venv}"
echo "==> Using $("$PY" --version) at $(command -v "$PY")"

if [[ ! -x "$VENV_DIR/bin/python" ]]; then
  echo "==> Creating virtual environment in $VENV_DIR"
  "$PY" -m venv "$VENV_DIR"
fi
VPY="$VENV_DIR/bin/python"
"$VPY" -m pip install --quiet --upgrade pip

playwright_pin="${CREEPY_CRAWLEY_PLAYWRIGHT_VERSION:-}"
preinstalled=0
if [[ "${PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD:-}" == "1" && -n "${PLAYWRIGHT_BROWSERS_PATH:-}" ]]; then
  preinstalled=1
  if [[ -z "$playwright_pin" ]] && command -v node >/dev/null 2>&1; then
    # The pre-installed browsers match the globally installed Node Playwright.
    playwright_pin="$(node -e "console.log(require('playwright/package.json').version)" 2>/dev/null || true)"
  fi
  if [[ -z "$playwright_pin" ]]; then
    echo "warning: browsers are pre-installed but their Playwright version is unknown;" >&2
    echo "         set CREEPY_CRAWLEY_PLAYWRIGHT_VERSION if Chromium fails to launch." >&2
  fi
fi

echo "==> Installing creepy-crawley (editable) with development dependencies"
if [[ -n "$playwright_pin" ]]; then
  echo "    pinning playwright==$playwright_pin"
  "$VPY" -m pip install --quiet -e ".[dev]" "playwright==$playwright_pin"
else
  echo "    using the CI pin in .github/ci-constraints.txt"
  "$VPY" -m pip install --quiet -c .github/ci-constraints.txt -e ".[dev]"
fi

if [[ "$install_browser" == 1 && "$preinstalled" == 0 ]]; then
  echo "==> Installing Playwright Chromium"
  "$VPY" -m playwright install chromium
fi

if [[ "$install_browser" == 1 ]]; then
  echo "==> Checking that Chromium starts"
  if "$VPY" - <<'PYCODE'
import os
from playwright.sync_api import sync_playwright
with sync_playwright() as p:
    b = p.chromium.launch(executable_path=os.environ.get("CREEPY_CRAWLEY_CHROMIUM_PATH") or None)
    import importlib.metadata
    print(f"    Playwright {importlib.metadata.version('playwright')}, Chromium {b.version} OK")
    b.close()
PYCODE
  then :
  else
    echo "warning: Chromium did not start. On Linux, missing system libraries can be" >&2
    echo "         installed with: $VPY -m playwright install-deps chromium" >&2
    exit 1
  fi
fi

echo "==> Done. Activate with: source $VENV_DIR/bin/activate"
