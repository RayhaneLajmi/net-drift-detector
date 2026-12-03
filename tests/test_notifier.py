import json

import pytest

from netdrift import notifier as notifier_module
from netdrift.notifier import DISCORD_LIMIT, Notifier, format_message

EVENT = {
    "id": 1,
    "device": "core-r1",
    "kind": "drift_detected",
    "severity": "critical",
    "summary": "2 changes, 1 flagged: Telnet enabled",
    "diff": "--- a\n+++ b\n@@ -1 +1 @@\n- transport input ssh\n+ transport input ssh telnet",
    "changes": [
        {"op": "+", "context": "line vty 0 4 > transport input ssh telnet", "severity": "critical",
         "rule_id": "telnet-enabled", "description": "Telnet enabled"},
        {"op": "-", "context": "x", "severity": "low", "rule_id": None, "description": None},
    ],
}


class FakeResponse:
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def read(self):
        return b"ok"


@pytest.fixture
def sent(monkeypatch):
    calls = []

    def fake_urlopen(request, timeout):
        calls.append((request.full_url, json.loads(request.data)))
        return FakeResponse()

    monkeypatch.setattr(notifier_module.urllib.request, "urlopen", fake_urlopen)
    return calls


def test_format_message_lists_flagged_changes_and_diff():
    title, body = format_message(EVENT)
    assert title == "[CRITICAL] core-r1: Config drift detected"
    assert "line vty 0 4 > transport input ssh telnet" in body
    assert "```diff" in body
    assert "x  (" not in body  # unflagged change not listed


def test_min_severity_gates_drift_but_not_errors():
    n = Notifier(slack_webhook="https://hooks.example/x", min_severity="high")
    assert n.should_notify(EVENT)
    assert not n.should_notify({**EVENT, "severity": "medium"})
    assert n.should_notify({**EVENT, "kind": "error", "severity": "medium"})
    assert not n.should_notify({**EVENT, "kind": "monitoring_started", "severity": "none"})


def test_slack_and_discord_payloads(sent):
    n = Notifier(slack_webhook="https://hooks.slack.test/a", discord_webhook="https://discord.test/b")
    assert n.send(EVENT) == []
    urls = [url for url, _ in sent]
    assert urls == ["https://hooks.slack.test/a", "https://discord.test/b"]
    assert "*[CRITICAL] core-r1" in sent[0][1]["text"]
    assert sent[1][1]["content"].startswith("**[CRITICAL] core-r1")


def test_discord_respects_length_limit(sent):
    huge = {**EVENT, "diff": "+" + "x" * 10000, "summary": "s" * 3000}
    Notifier(discord_webhook="https://discord.test/b").send(huge)
    assert len(sent[0][1]["content"]) <= DISCORD_LIMIT


def test_failing_channel_reported_not_raised(monkeypatch):
    def boom(request, timeout):
        raise OSError("network down")

    monkeypatch.setattr(notifier_module.urllib.request, "urlopen", boom)
    errors = Notifier(slack_webhook="https://hooks.slack.test/a").send(EVENT)
    assert errors and "network down" in errors[0]


def test_webhook_must_be_https():
    with pytest.raises(ValueError):
        Notifier(slack_webhook="http://insecure.test")


def test_from_env(monkeypatch):
    monkeypatch.setenv("NETDRIFT_DISCORD_WEBHOOK", "https://discord.test/b")
    monkeypatch.setenv("NETDRIFT_NOTIFY_MIN_SEVERITY", "HIGH")
    monkeypatch.delenv("NETDRIFT_SLACK_WEBHOOK", raising=False)
    monkeypatch.delenv("NETDRIFT_SMTP_HOST", raising=False)
    n = Notifier.from_env()
    assert n.enabled and n.min_severity == "high" and n.slack_webhook is None
