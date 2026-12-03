import json

from conftest import cli_args

from netdrift.cli import EXIT_CLEAN, EXIT_COLLECTION_ERROR, EXIT_CONFIG_ERROR, EXIT_HIGH_DRIFT, main
from netdrift.storage import Store


def run_json(project, capsys, *extra):
    code = main(cli_args(project, "check", "--mock", "--no-notify", "--json", *extra))
    return code, json.loads(capsys.readouterr().out)


def test_mock_check_detects_and_classifies_drift(project, capsys):
    code, results = run_json(project, capsys)
    assert code == EXIT_HIGH_DRIFT
    by_name = {r["device"]: r for r in results}

    core = by_name["core-r1"]
    assert core["status"] == "drift" and core["severity"] == "critical"
    rules_hit = {c["rule_id"] for c in core["changes"]}
    assert {"telnet-enabled", "local-accounts", "snmp", "firewall-acl", "logging-ntp"} <= rules_hit
    assert "$9$" not in core["diff"] and "public" not in core["diff"]  # secrets redacted

    edge = by_name["edge-fw1"]
    assert edge["severity"] == "critical"
    assert {c["rule_id"] for c in edge["changes"]} == {"telnet-enabled", "firewall-acl", "management-services"}
    # The wrapped firewall line in the baseline equals the flat one in running: not reported.
    assert not any("established" in c["line"] for c in edge["changes"])

    # Junos box only differs in its commit timestamp: normalization makes it clean.
    assert by_name["branch-r2"]["status"] == "clean"


def test_second_run_creates_no_new_events(project, capsys):
    run_json(project, capsys)
    _, second = run_json(project, capsys)
    assert all(r["event"] is None for r in second)


def test_accept_then_check_is_clean(project, capsys):
    assert main(cli_args(project, "accept", "core-r1", "--mock")) == EXIT_CLEAN
    capsys.readouterr()
    code, results = run_json(project, capsys, "-d", "core-r1")
    assert code == EXIT_CLEAN
    assert results[0]["status"] == "clean"
    kinds = [e["kind"] for e in Store(project / "netdrift.db").events(device="core-r1")]
    assert "baseline_accepted" in kinds


def test_missing_mock_file_is_collection_error(project, capsys):
    (project / "mock_configs" / "edge-fw1.rsc").unlink()
    code, results = run_json(project, capsys, "-d", "edge-fw1")
    assert code == EXIT_COLLECTION_ERROR
    assert results[0]["status"] == "error"


def test_unknown_device_is_config_error(project, capsys):
    assert main(cli_args(project, "check", "--mock", "-d", "nope")) == EXIT_CONFIG_ERROR


def test_human_output_and_history(project, capsys):
    main(cli_args(project, "check", "--mock", "--no-notify"))
    out = capsys.readouterr().out
    assert "core-r1" in out and "CRITICAL" in out and "IN SYNC" in out
    assert main(cli_args(project, "history")) == EXIT_CLEAN
    assert "drift detected" in capsys.readouterr().out
    assert main(cli_args(project, "status")) == EXIT_CLEAN


def test_demo_seeds_a_timeline(project, capsys):
    assert main(cli_args(project, "demo")) == EXIT_CLEAN
    events = Store(project / "netdrift.db").events(limit=100)
    kinds = {e["kind"] for e in events}
    assert {"monitoring_started", "drift_detected", "drift_resolved", "error", "recovered"} <= kinds
    # refuses to overwrite without --force
    assert main(cli_args(project, "demo")) == EXIT_CONFIG_ERROR
