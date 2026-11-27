"""Serialise crawl results to JSON files."""

from __future__ import annotations

import contextlib
import json
import re
from datetime import datetime
from pathlib import Path
from urllib.parse import urlsplit

from creepy_crawley.models import CrawlResult

_UNSAFE_FILENAME_CHARS = re.compile(r"[^a-z0-9.-]+")
_MAX_HOST_PART = 100


def to_json(result: CrawlResult) -> str:
    """Serialise a result as pretty-printed UTF-8 JSON."""
    return json.dumps(result.to_dict(), indent=2, ensure_ascii=False) + "\n"


def result_filename(result: CrawlResult) -> str:
    """Build ``<host>[_<port>]_<YYYYMMDDTHHMMSSZ>.json`` from the requested URL.

    The hostname is used rather than the registrable domain: registrable-domain
    grouping needs the Public Suffix List and arrives with site classification.
    """
    parts = urlsplit(result.visit.requested_url)
    host = (parts.hostname or "unknown").lower()
    with contextlib.suppress(UnicodeError):
        host = host.encode("idna").decode("ascii")
    host = _UNSAFE_FILENAME_CHARS.sub("_", host).strip("._-")[:_MAX_HOST_PART] or "unknown"
    try:
        port = parts.port
    except ValueError:
        port = None
    if port is not None:
        host = f"{host}_{port}"

    started = datetime.fromisoformat(result.visit.started_at.replace("Z", "+00:00"))
    return f"{host}_{started.strftime('%Y%m%dT%H%M%SZ')}.json"


def write_result(result: CrawlResult, output_dir: Path | str) -> Path:
    """Write ``result`` into ``output_dir`` and return the file path.

    Existing files are never overwritten: a numeric suffix is added instead.
    """
    directory = Path(output_dir)
    directory.mkdir(parents=True, exist_ok=True)
    base = result_filename(result)
    stem, suffix = base[: -len(".json")], ".json"
    payload = to_json(result)
    for attempt in range(1000):
        path = directory / (base if attempt == 0 else f"{stem}-{attempt}{suffix}")
        try:
            with path.open("x", encoding="utf-8") as handle:
                handle.write(payload)
        except FileExistsError:
            continue
        return path
    raise FileExistsError(f"Could not find a free filename for {base} in {directory}")
