"""Loading and validating inventory.yaml and rules.yaml."""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

import yaml

SEVERITIES = ("none", "low", "medium", "high", "critical")
RULE_SEVERITIES = SEVERITIES[1:]
SUPPORTED_DEVICE_TYPES = (
    "cisco_ios",
    "cisco_xe",
    "cisco_nxos",
    "arista_eos",
    "juniper_junos",
    "mikrotik_routeros",
)


def severity_rank(severity: str) -> int:
    return SEVERITIES.index(severity)


class ConfigError(Exception):
    """Raised when the inventory or rules file is missing or invalid."""


@dataclass(frozen=True)
class Device:
    name: str
    host: str
    device_type: str
    baseline: Path
    mock_running: Path | None = None
    port: int = 22
    username_env: str = "NETDRIFT_USERNAME"
    password_env: str = "NETDRIFT_PASSWORD"
    secret_env: str | None = None


@dataclass(frozen=True)
class Rule:
    id: str
    pattern: re.Pattern[str]
    severity: str
    description: str

    def matches(self, candidates: Iterable[str]) -> bool:
        return any(self.pattern.search(c) for c in candidates)


def _read_yaml(path: Path, what: str) -> dict:
    if not path.is_file():
        raise ConfigError(f"{what} file not found: {path}")
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise ConfigError(f"{what} file {path} is not valid YAML: {exc}") from None
    if data is None:
        return {}
    if not isinstance(data, dict):
        raise ConfigError(f"{what} file {path} must contain a mapping at the top level")
    return data


def load_inventory(path: str | Path) -> list[Device]:
    """Load devices. Relative file paths are resolved against the inventory file's folder."""
    path = Path(path)
    data = _read_yaml(path, "inventory")
    entries = data.get("devices")
    if not isinstance(entries, list) or not entries:
        raise ConfigError(f"inventory {path} must define a non-empty 'devices' list")

    base = path.resolve().parent
    devices: list[Device] = []
    seen: set[str] = set()
    for index, entry in enumerate(entries, start=1):
        if not isinstance(entry, dict):
            raise ConfigError(f"inventory device #{index} must be a mapping")
        missing = [key for key in ("name", "host", "device_type", "baseline") if not entry.get(key)]
        if missing:
            raise ConfigError(f"inventory device #{index} is missing: {', '.join(missing)}")

        name = str(entry["name"])
        if name in seen:
            raise ConfigError(f"duplicate device name in inventory: {name}")
        seen.add(name)

        device_type = entry["device_type"]
        if device_type not in SUPPORTED_DEVICE_TYPES:
            raise ConfigError(
                f"device {name}: unsupported device_type {device_type!r} "
                f"(supported: {', '.join(SUPPORTED_DEVICE_TYPES)})"
            )
        try:
            port = int(entry.get("port", 22))
        except (TypeError, ValueError):
            raise ConfigError(f"device {name}: port must be an integer") from None

        mock = entry.get("mock_running")
        devices.append(
            Device(
                name=name,
                host=str(entry["host"]),
                device_type=device_type,
                baseline=(base / entry["baseline"]).resolve(),
                mock_running=(base / mock).resolve() if mock else None,
                port=port,
                username_env=str(entry.get("username_env", "NETDRIFT_USERNAME")),
                password_env=str(entry.get("password_env", "NETDRIFT_PASSWORD")),
                secret_env=entry.get("secret_env"),
            )
        )
    return devices


def load_rules(path: str | Path) -> list[Rule]:
    path = Path(path)
    data = _read_yaml(path, "rules")
    entries = data.get("rules") or []
    if not isinstance(entries, list):
        raise ConfigError(f"rules file {path}: 'rules' must be a list")

    rules: list[Rule] = []
    seen: set[str] = set()
    for index, entry in enumerate(entries, start=1):
        if not isinstance(entry, dict) or not entry.get("id") or not entry.get("pattern"):
            raise ConfigError(f"rule #{index} needs at least 'id' and 'pattern'")
        rule_id = str(entry["id"])
        if rule_id in seen:
            raise ConfigError(f"duplicate rule id: {rule_id}")
        seen.add(rule_id)

        severity = str(entry.get("severity", "high")).lower()
        if severity not in RULE_SEVERITIES:
            raise ConfigError(
                f"rule {rule_id}: severity must be one of {', '.join(RULE_SEVERITIES)}, got {severity!r}"
            )
        try:
            pattern = re.compile(str(entry["pattern"]), re.IGNORECASE)
        except re.error as exc:
            raise ConfigError(f"rule {rule_id}: invalid regex: {exc}") from None
        rules.append(Rule(rule_id, pattern, severity, str(entry.get("description", rule_id))))
    return rules
