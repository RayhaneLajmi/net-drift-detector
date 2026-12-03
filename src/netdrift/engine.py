"""Run drift checks across the inventory and feed the results to storage and notifications."""

from __future__ import annotations

import hashlib
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timezone

from .collector import Collector, CollectorError
from .config import Device, Rule, severity_rank
from .differ import DriftResult, compare
from .normalizer import normalize
from .notifier import Notifier
from .redact import redact_text
from .storage import Store


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


@dataclass
class CheckOutcome:
    device: Device
    status: str  # "clean" | "drift" | "error"
    result: DriftResult | None = None
    error: str | None = None
    running_lines: list[str] | None = None
    event: dict | None = None
    notify_errors: list[str] = field(default_factory=list)

    @property
    def severity(self) -> str:
        return self.result.severity if self.result else "none"

    def summary(self) -> str:
        if self.status == "error":
            return self.error or "collection failed"
        if self.status == "clean" or self.result is None:
            return "in sync with the golden baseline"
        changes = self.result.changes
        flagged = sorted(self.result.flagged, key=lambda c: severity_rank(c.severity), reverse=True)
        text = f"{len(changes)} change{'s' if len(changes) != 1 else ''}"
        if flagged:
            reasons = list(dict.fromkeys(c.description for c in flagged))
            text += f", {len(flagged)} flagged: " + "; ".join(reasons[:3])
            if len(reasons) > 3:
                text += f" (+{len(reasons) - 3} more)"
        return text

    def to_dict(self) -> dict:
        return {
            "device": self.device.name,
            "device_type": self.device.device_type,
            "status": self.status,
            "severity": self.severity,
            "summary": self.summary(),
            "error": self.error,
            "changes": [c.to_dict() for c in self.result.changes] if self.result else [],
            "diff": self.result.redacted_diff if self.result else "",
            "event": self.event["kind"] if self.event else None,
        }


def check_device(device: Device, collector: Collector, rules: list[Rule]) -> CheckOutcome:
    try:
        raw_running = collector.fetch(device)
    except CollectorError as exc:
        return CheckOutcome(device, "error", error=str(exc))
    except Exception as exc:  # never let one device abort the whole run
        return CheckOutcome(device, "error", error=f"{device.name}: unexpected {type(exc).__name__}: {exc}")

    try:
        raw_golden = device.baseline.read_text(encoding="utf-8")
    except OSError as exc:
        return CheckOutcome(device, "error", error=f"{device.name}: cannot read baseline {device.baseline}: {exc.strerror}")

    golden = normalize(raw_golden, device.device_type)
    running = normalize(raw_running, device.device_type)
    result = compare(device.name, golden, running, device.device_type, rules)
    return CheckOutcome(device, "drift" if result.has_drift else "clean", result=result, running_lines=running)


def run_checks(
    devices: list[Device],
    collector: Collector,
    rules: list[Rule],
    *,
    store: Store | None = None,
    notifier: Notifier | None = None,
    workers: int = 8,
    now: str | None = None,
) -> list[CheckOutcome]:
    """Check devices in parallel, then record and notify in inventory order."""
    if not devices:
        return []
    with ThreadPoolExecutor(max_workers=max(1, min(workers, len(devices)))) as pool:
        outcomes = list(pool.map(lambda d: check_device(d, collector, rules), devices))

    ts = now or utc_now()
    for outcome in outcomes:
        if store is not None:
            if outcome.running_lines is not None:
                text = "\n".join(outcome.running_lines)
                sha = hashlib.sha256(text.encode("utf-8")).hexdigest()
                store.save_snapshot(outcome.device.name, sha, redact_text(text), ts)
            result = outcome.result
            outcome.event = store.record_check(
                outcome.device.name,
                outcome.status,
                ts,
                severity=outcome.severity,
                drift_hash=result.drift_hash if result else None,
                summary=outcome.summary(),
                diff=result.redacted_diff if result else None,
                changes=[c.to_dict() for c in result.changes] if result else None,
            )
        if notifier is not None and outcome.event is not None:
            outcome.notify_errors = notifier.send(outcome.event)
    return outcomes
