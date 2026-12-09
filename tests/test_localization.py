import re

import pytest

from app.ui.localization import localize_reason

reasons = pytest.importorskip("fraudurl.reasons")

# Lookup-based signals are never produced: the adapter keeps the model offline.
_ONLINE_PREFIXES = ("dns_", "domain_age", "days_", "reg_period", "status_n")
_OFFLINE = sorted(name for name in reasons.PHRASES if not name.startswith(_ONLINE_PREFIXES))


@pytest.mark.parametrize("name", _OFFLINE)
def test_every_offline_reason_is_translated(name):
    for value in (0.0, 0.1, 1.0, 3.0, 25.0):
        text = localize_reason(reasons.describe(name, value, 1.0))
        assert re.search("[а-яё]", text), text
        assert "повышает риск" in text
        leftover = re.search(r"\b(the|of|in|is|no|characters?|hostname|domain|path)\b", text)
        assert not leftover, text


def test_domain_ending_reason():
    text = localize_reason(reasons.describe("tld_logit", 2.0, 1.0, {"_tld": "top"}))
    assert text.startswith("доменная зона .top")
