"""Optional smoke test against the public internet.

Deselected by default. Run on a machine with normal internet access with::

    pytest -m network
"""

from __future__ import annotations

import pytest

from creepy_crawley.crawler import crawl
from creepy_crawley.models import Outcome

pytestmark = [pytest.mark.network, pytest.mark.usefixtures("browser_ready")]


def test_example_com() -> None:
    visit = crawl("https://example.com/").visit
    assert visit.outcome is Outcome.SUCCESS, visit.error
    assert visit.http_status == 200
    assert visit.final_url is not None and visit.final_url.startswith("https://example.com")
    assert visit.title
