"""Compare golden and running configs, place each change in its config section, and grade it."""

from __future__ import annotations

import difflib
import hashlib
from dataclasses import dataclass, field

from .config import Rule, severity_rank
from .redact import redact_line, redact_text

_MIKROTIK_COMMANDS = {"add", "set", "remove", "disable", "enable", "print", "export", "unset"}


# --- section paths -------------------------------------------------------------------------

def section_paths(lines: list[str], device_type: str) -> list[tuple[str, ...]]:
    """For every line, the chain of parent sections it lives under.

    `transport input telnet` inside `line vty 0 4` gets the path ("line vty 0 4",), so rules can
    match on the section as well as on the line itself.
    """
    if device_type == "juniper_junos":
        return _brace_paths(lines)
    if device_type == "mikrotik_routeros":
        return _mikrotik_paths(lines)
    return _indent_paths(lines)


def _indent_paths(lines: list[str]) -> list[tuple[str, ...]]:
    stack: list[tuple[int, str]] = []
    paths = []
    for line in lines:
        indent = len(line) - len(line.lstrip(" "))
        while stack and stack[-1][0] >= indent:
            stack.pop()
        paths.append(tuple(text for _, text in stack))
        stack.append((indent, line.strip()))
    return paths


def _brace_paths(lines: list[str]) -> list[tuple[str, ...]]:
    stack: list[str] = []
    paths = []
    for line in lines:
        stripped = line.strip()
        if stripped == "}":
            paths.append(tuple(stack))
            if stack:
                stack.pop()
            continue
        paths.append(tuple(stack))
        if stripped.endswith("{"):
            stack.append(stripped[:-1].strip())
    return paths


def _mikrotik_paths(lines: list[str]) -> list[tuple[str, ...]]:
    current: str | None = None
    paths = []
    for line in lines:
        stripped = line.strip()
        if stripped.startswith("/"):
            tokens = stripped.split()
            command_at = next((i for i, t in enumerate(tokens) if t in _MIKROTIK_COMMANDS), None)
            if command_at is None:  # a bare menu header such as "/ip firewall filter"
                current = stripped
                paths.append(())
            else:  # a one-line command: "/ip address add ..."
                paths.append((" ".join(tokens[:command_at]),))
            continue
        paths.append((current,) if current else ())
    return paths


# --- results -------------------------------------------------------------------------------

@dataclass(frozen=True)
class Change:
    op: str  # "+" present in running but not in golden, "-" missing from running
    line: str
    path: tuple[str, ...]
    severity: str
    rule_id: str | None = None
    description: str | None = None

    @property
    def context(self) -> str:
        """Human-readable location, secrets masked: 'line vty 0 4 > transport input telnet'."""
        return " > ".join(redact_line(part) for part in (*self.path, self.line))

    def to_dict(self) -> dict:
        return {
            "op": self.op,
            "line": redact_line(self.line),
            "path": [redact_line(p) for p in self.path],
            "context": self.context,
            "severity": self.severity,
            "rule_id": self.rule_id,
            "description": self.description,
        }


@dataclass
class DriftResult:
    device: str
    changes: list[Change] = field(default_factory=list)
    diff_text: str = ""

    @property
    def has_drift(self) -> bool:
        return bool(self.changes)

    @property
    def flagged(self) -> list[Change]:
        return [c for c in self.changes if c.rule_id]

    @property
    def severity(self) -> str:
        if not self.changes:
            return "none"
        return max((c.severity for c in self.changes), key=severity_rank)

    @property
    def drift_hash(self) -> str | None:
        """Fingerprint of *what* drifted, so the same drift is not re-alerted on every run."""
        if not self.changes:
            return None
        material = "\n".join(f"{c.op}{' > '.join(c.path)}|{c.line}" for c in self.changes)
        return hashlib.sha256(material.encode("utf-8")).hexdigest()

    @property
    def redacted_diff(self) -> str:
        return redact_text(self.diff_text)


# --- comparison ----------------------------------------------------------------------------

def classify(line: str, path: tuple[str, ...], rules: list[Rule]) -> Rule | None:
    """The most severe rule matching the line or any of its parent sections."""
    candidates = [*path, line.strip()]
    best: Rule | None = None
    for rule in rules:
        if rule.matches(candidates) and (best is None or severity_rank(rule.severity) > severity_rank(best.severity)):
            best = rule
    return best


def _change(op: str, line: str, path: tuple[str, ...], rules: list[Rule]) -> Change:
    rule = classify(line, path, rules)
    if rule is None:
        return Change(op, line.strip(), path, "low")
    return Change(op, line.strip(), path, rule.severity, rule.id, rule.description)


def compare(
    device: str,
    golden: list[str],
    running: list[str],
    device_type: str,
    rules: list[Rule],
    context_lines: int = 3,
) -> DriftResult:
    golden_paths = section_paths(golden, device_type)
    running_paths = section_paths(running, device_type)

    changes: list[Change] = []
    matcher = difflib.SequenceMatcher(a=golden, b=running, autojunk=False)
    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag == "equal":
            continue
        for i in range(i1, i2):
            if golden[i].strip() not in ("{", "}"):
                changes.append(_change("-", golden[i], golden_paths[i], rules))
        for j in range(j1, j2):
            if running[j].strip() not in ("{", "}"):
                changes.append(_change("+", running[j], running_paths[j], rules))

    diff_text = "\n".join(
        difflib.unified_diff(
            golden,
            running,
            fromfile=f"{device} (golden)",
            tofile=f"{device} (running)",
            lineterm="",
            n=context_lines,
        )
    )
    return DriftResult(device, changes, diff_text)
