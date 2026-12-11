"""The generated output path blocks external IPv6 regardless of the input rules."""
import copy

import pytest

from deploy.check_ipv6 import ipv6_closed


@pytest.mark.parametrize("left", [None, "ip", 1, {"payload": "ip"}])
def test_malformed_match_is_refused_by_the_library(left):
    changed = table()
    changed["nftables"][1]["rule"]["expr"][0]["match"]["left"] = left
    assert not ipv6_closed(changed)


def match(left, right):
    return {"match": {"op": "==", "left": left, "right": right}}


def table():
    def rule(chain, expr):
        return {"rule": {"family": "inet", "table": "cleaner_egress", "chain": chain, "expr": expr}}
    return {"nftables": [
        rule("output", [match({"meta": {"key": "skuid"}}, 1001), {"jump": {"target": "cleaner"}}]),
        rule("cleaner", [match({"payload": {"protocol": "ip", "field": "daddr"}}, {"set": ["127.0.0.0/8"]}), {"return": None}]),
        rule("cleaner", [match({"payload": {"protocol": "ip6", "field": "daddr"}}, "::1"), {"return": None}]),
        rule("cleaner", [match({"meta": {"key": "nfproto"}}, "ipv4"), match({"payload": {"protocol": "tcp", "field": "dport"}}, 443), {"return": None}]),
        rule("cleaner", [match({"meta": {"key": "l4proto"}}, "tcp"), {"reject": {"type": "tcp reset"}}]),
        rule("cleaner", [{"reject": None}]),
        rule("input", [match({"meta": {"key": "nfproto"}}, "ipv6"), {"drop": None}]),
        {"table": {"family": "inet", "name": "cleaner_egress"}},
        {"chain": {"family": "inet", "table": "cleaner_egress", "name": "output", "type": "filter", "hook": "output"}},
        {"chain": {"family": "inet", "table": "cleaner_egress", "name": "cleaner"}},
    ]}


def test_generated_rules_pass_and_external_ipv6_return_or_missing_reject_fails():
    original = table()
    assert ipv6_closed(original)
    changed = copy.deepcopy(original)
    changed["nftables"][3]["rule"]["expr"][0]["match"]["right"] = "ipv6"
    assert not ipv6_closed(changed)
    changed = copy.deepcopy(original)
    changed["nftables"][5]["rule"]["expr"] = [{"return": None}]
    assert not ipv6_closed(changed)


def test_missing_or_incorrect_tcp_reset_is_refused():
    changed = table()
    del changed["nftables"][4]
    assert not ipv6_closed(changed)
    changed = table()
    changed["nftables"][4]["rule"]["expr"][1] = {"reject": None}
    assert not ipv6_closed(changed)


def test_only_an_active_output_hook_for_a_numeric_uid_counts():
    changed = table()
    changed["nftables"][-3]["table"]["flags"] = ["dormant"]
    assert not ipv6_closed(changed)
    changed = table()
    del changed["nftables"][-2]["chain"]["hook"]
    assert not ipv6_closed(changed)
    changed = table()
    changed["nftables"][0]["rule"]["expr"][0]["match"]["right"] = True
    assert not ipv6_closed(changed)
