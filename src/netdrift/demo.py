"""Seed a database with a realistic 10-day drift history, so the timeline UI has something to show."""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime, timedelta, timezone

from .collector import CollectorError
from .config import Device, Rule
from .engine import run_checks
from .storage import Store

# A step: (hours from now, device name or None for all devices, what the device returns)
#   "golden"  -> running config identical to the baseline
#   "running" -> the device's mock_running file (the drifted state)
#   "error:<message>" -> the device could not be reached
#   a callable(golden, running) -> text for a custom intermediate state
Step = tuple[int, str | None, "str | Callable[[str, str], str]"]

STEPS: list[Step] = [
    (-24 * 9, None, "golden"),
    (-24 * 7 + 3, "core-r1", lambda g, r: g.replace(" description Uplink to ISP", " description Uplink to ISP-B (temp)")),
    (-24 * 6 + 1, "core-r1", "golden"),
    (-24 * 5 + 5, "edge-fw1", lambda g, r: g.replace(
        'add action=drop chain=input comment="drop everything else from WAN"',
        'add action=accept chain=input comment="temp winbox from anywhere" dst-port=8291 in-interface=ether1 protocol=tcp\n'
        'add action=drop chain=input comment="drop everything else from WAN"',
    )),
    (-24 * 4 + 2, "edge-fw1", "golden"),
    (-24 * 3 + 4, "branch-r2", "error:branch-r2 (10.30.0.2): NetmikoTimeoutException: TCP connection to device failed"),
    (-24 * 3 + 5, "branch-r2", "error:branch-r2 (10.30.0.2): NetmikoTimeoutException: TCP connection to device failed"),
    (-24 * 2 + 6, "branch-r2", "golden"),
    (-24 * 1 + 2, "core-r1", "running"),
    (-24 * 1 + 8, "edge-fw1", "running"),
    (-2, None, "running"),
]


class _ScriptedCollector:
    def __init__(self, outputs: dict[str, str]):
        self.outputs = outputs

    def fetch(self, device: Device) -> str:
        text = self.outputs[device.name]
        if text.startswith("error:"):
            raise CollectorError(text[len("error:"):])
        return text


def seed_demo(store: Store, devices: list[Device], rules: list[Rule], now: datetime | None = None) -> int:
    """Replay STEPS into `store`. Returns the number of timeline events created."""
    now = now or datetime.now(timezone.utc).replace(minute=0, second=0, microsecond=0)
    texts: dict[str, tuple[str, str]] = {}
    for device in devices:
        golden = device.baseline.read_text(encoding="utf-8")
        running = (
            device.mock_running.read_text(encoding="utf-8")
            if device.mock_running and device.mock_running.is_file()
            else golden
        )
        texts[device.name] = (golden, running)

    created = 0
    for hours, name, action in STEPS:
        targets = [d for d in devices if name is None or d.name == name]
        if not targets:
            continue
        outputs = {}
        for device in targets:
            golden, running = texts[device.name]
            if callable(action):
                outputs[device.name] = action(golden, running)
            elif action == "golden":
                outputs[device.name] = golden
            elif action == "running":
                outputs[device.name] = running
            else:
                outputs[device.name] = action
        ts = (now + timedelta(hours=hours)).isoformat().replace("+00:00", "Z")
        outcomes = run_checks(targets, _ScriptedCollector(outputs), rules, store=store, now=ts)
        created += sum(1 for o in outcomes if o.event)
    return created
