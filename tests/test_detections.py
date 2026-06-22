import time

import pytest
from conftest import fired_rule_ids, load_cases, send

CASES = load_cases()
IDS = [c["id"] for c in CASES]

pytestmark = pytest.mark.usefixtures("wait_for_waf")


@pytest.mark.parametrize("case", CASES, ids=IDS)
def test_detection(case):
    marker, resp = send(case)
    expect = case["expect"]

    if expect["blocked"]:
        assert resp.status_code == 403, (
            f"{case['id']}: expected the attack to be blocked (403), got {resp.status_code}"
        )
    else:
        assert resp.status_code != 403, (
            f"{case['id']}: benign request was blocked (403) — false positive"
        )

    prefix = expect.get("rule_prefix")
    if prefix is None:
        return

    # The audit log is written asynchronously; give it a moment to flush.
    rules = []
    for _ in range(10):
        rules = fired_rule_ids(marker)
        if any(r.startswith(prefix) for r in rules):
            break
        time.sleep(0.5)

    assert any(r.startswith(prefix) for r in rules), (
        f"{case['id']}: expected a rule from family {prefix} to fire, saw {sorted(set(rules))}"
    )
