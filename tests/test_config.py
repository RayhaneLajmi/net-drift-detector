import pytest

from netdrift.config import ConfigError, load_inventory, load_rules


def write(tmp_path, name, text):
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return path


def test_paths_resolve_relative_to_inventory(devices, project):
    core = next(d for d in devices if d.name == "core-r1")
    assert core.baseline == (project / "baselines" / "core-r1.cfg").resolve()
    assert core.mock_running.is_file()


@pytest.mark.parametrize(
    ("body", "message"),
    [
        ("devices: []", "non-empty 'devices'"),
        ("devices:\n  - name: a\n    host: h\n    device_type: cisco_ios\n", "missing: baseline"),
        ("devices:\n  - {name: a, host: h, device_type: vyos, baseline: x}\n", "unsupported device_type"),
        (
            "devices:\n  - {name: a, host: h, device_type: cisco_ios, baseline: x}\n"
            "  - {name: a, host: h2, device_type: cisco_ios, baseline: y}\n",
            "duplicate device name",
        ),
        ("devices: [", "not valid YAML"),
    ],
)
def test_inventory_errors(tmp_path, body, message):
    with pytest.raises(ConfigError, match=message):
        load_inventory(write(tmp_path, "inv.yaml", body))


def test_missing_inventory_file(tmp_path):
    with pytest.raises(ConfigError, match="not found"):
        load_inventory(tmp_path / "nope.yaml")


@pytest.mark.parametrize(
    ("body", "message"),
    [
        ("rules:\n  - {id: x, pattern: '(', severity: high}\n", "invalid regex"),
        ("rules:\n  - {id: x, pattern: a, severity: urgent}\n", "severity must be one of"),
        ("rules:\n  - {pattern: a}\n", "needs at least"),
        ("rules:\n  - {id: x, pattern: a}\n  - {id: x, pattern: b}\n", "duplicate rule id"),
    ],
)
def test_rule_errors(tmp_path, body, message):
    with pytest.raises(ConfigError, match=message):
        load_rules(write(tmp_path, "rules.yaml", body))


def test_shipped_rules_load(rules):
    assert {r.id for r in rules} >= {"telnet-enabled", "firewall-acl", "routing"}
