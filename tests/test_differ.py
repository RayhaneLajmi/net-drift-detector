from netdrift.differ import compare, section_paths
from netdrift.normalizer import normalize

GOLDEN_IOS = """\
hostname r1
interface Gi0/1
 description Core link
 ip address 10.0.0.1 255.255.255.0
line vty 0 4
 access-class MGMT in
 transport input ssh
"""


def _compare(golden, running, rules, device_type="cisco_ios"):
    return compare("r1", normalize(golden, device_type), normalize(running, device_type), device_type, rules)


def test_identical_configs_have_no_drift(rules):
    result = _compare(GOLDEN_IOS, GOLDEN_IOS, rules)
    assert not result.has_drift
    assert result.severity == "none"
    assert result.drift_hash is None
    assert result.diff_text == ""


def test_noise_only_differences_are_not_drift(rules):
    running = "! Last configuration change at 01:02:03 UTC Thu Dec 3 2026\n" + GOLDEN_IOS
    assert not _compare(GOLDEN_IOS, running, rules).has_drift


def test_telnet_on_vty_is_critical_and_located_in_its_section(rules):
    running = GOLDEN_IOS.replace("transport input ssh", "transport input ssh telnet")
    result = _compare(GOLDEN_IOS, running, rules)
    assert result.severity == "critical"
    added = next(c for c in result.changes if c.op == "+")
    assert added.rule_id == "telnet-enabled"
    assert added.path == ("line vty 0 4",)
    assert added.context == "line vty 0 4 > transport input ssh telnet"
    removed = next(c for c in result.changes if c.op == "-")
    assert removed.rule_id == "remote-access-lines"  # matched through its parent section
    assert removed.severity == "high"


def test_unmatched_change_is_low(rules):
    running = GOLDEN_IOS.replace("description Core link", "description Core link (temp)")
    result = _compare(GOLDEN_IOS, running, rules)
    assert result.severity == "low"
    assert result.flagged == []
    assert len(result.changes) == 2


def test_drift_hash_is_stable_and_specific(rules):
    a = GOLDEN_IOS.replace("description Core link", "description A")
    b = GOLDEN_IOS.replace("description Core link", "description B")
    assert _compare(GOLDEN_IOS, a, rules).drift_hash == _compare(GOLDEN_IOS, a, rules).drift_hash
    assert _compare(GOLDEN_IOS, a, rules).drift_hash != _compare(GOLDEN_IOS, b, rules).drift_hash


def test_secrets_are_redacted_in_diff_and_changes_but_still_detected(rules):
    golden = "username ops privilege 15 secret 9 $9$OLDHASH\n"
    running = "username ops privilege 15 secret 9 $9$NEWHASH\n"
    result = _compare(golden, running, rules)
    assert result.has_drift and result.severity == "critical"
    assert "HASH" not in result.redacted_diff
    assert all("HASH" not in str(c.to_dict()) for c in result.changes)


def test_indent_section_paths():
    lines = ["router ospf 1", " network 10.0.0.0 0.0.0.255 area 0", "ip route 0.0.0.0 0.0.0.0 1.1.1.1"]
    assert section_paths(lines, "cisco_ios") == [(), ("router ospf 1",), ()]


def test_junos_brace_paths_and_rules(rules):
    golden = "system {\n    services {\n        ssh;\n    }\n}\n"
    running = "system {\n    services {\n        ssh;\n        telnet;\n    }\n}\n"
    result = _compare(golden, running, rules, "juniper_junos")
    [change] = result.changes
    assert change.path == ("system", "services")
    assert change.rule_id == "telnet-enabled"


def test_mikrotik_menu_paths_and_firewall_rule(rules):
    golden = "/ip firewall filter\nadd action=drop chain=input\n"
    running = "/ip firewall filter\nadd action=accept chain=input dst-port=8291 protocol=tcp\nadd action=drop chain=input\n"
    result = _compare(golden, running, rules, "mikrotik_routeros")
    [change] = result.changes
    assert change.path == ("/ip firewall filter",)
    assert change.rule_id == "firewall-acl"
    assert change.severity == "high"


def test_mikrotik_one_line_command_path():
    assert section_paths(["/ip address add address=10.0.0.1/24"], "mikrotik_routeros") == [("/ip address",)]
