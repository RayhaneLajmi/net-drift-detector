"""Strip volatile noise from device configs so only real changes show up as drift.

Routers stamp their running config with timestamps, byte counts and save dates. Without
removing those, every single check would report drift.
"""

from __future__ import annotations

import re
from functools import lru_cache

CISCO_STYLE = {"cisco_ios", "cisco_xe", "cisco_nxos", "arista_eos"}

_IOS_NOISE = [
    r"^Building configuration\.\.\.$",
    r"^Current configuration\s*:\s*\d+ bytes$",
    r"^! Last configuration change at ",
    r"^! NVRAM config last updated at ",
    r"^! No configuration change since last restart",
    r"^ntp clock-period \d+$",
]

NOISE_PATTERNS: dict[str, list[str]] = {
    "cisco_ios": _IOS_NOISE,
    "cisco_xe": _IOS_NOISE,
    "cisco_nxos": [
        r"^!Command: show running-config",
        r"^!Running configuration last done at:",
        r"^!Time: ",
    ],
    "arista_eos": [
        r"^! Command: show running-config",
        r"^! device: ",
        r"^! Time: ",
    ],
    "juniper_junos": [
        r"^## Last commit: ",
        r"^## Last changed: ",
    ],
    "mikrotik_routeros": [
        r"^# \S+ \d{1,2}:\d{2}:\d{2} by RouterOS",
        r"^# software id = ",
    ],
}


@lru_cache(maxsize=None)
def _compiled(device_type: str) -> tuple[re.Pattern[str], ...]:
    return tuple(re.compile(p) for p in NOISE_PATTERNS.get(device_type, []))


def _join_continuations(lines: list[str]) -> list[str]:
    """RouterOS `/export` wraps long commands with a trailing backslash."""
    joined: list[str] = []
    buffer: str | None = None
    for line in lines:
        if buffer is not None:
            line = buffer + " " + line.strip()
            buffer = None
        if line.rstrip().endswith("\\"):
            buffer = line.rstrip()[:-1].rstrip()
            continue
        joined.append(line)
    if buffer is not None:
        joined.append(buffer)
    return joined


def normalize(raw_config: str, device_type: str) -> list[str]:
    """Return the config as a list of meaningful lines, with noise removed."""
    text = raw_config.replace("\r\n", "\n").replace("\r", "\n").expandtabs()
    lines = text.split("\n")
    if device_type == "mikrotik_routeros":
        lines = _join_continuations(lines)

    noise = _compiled(device_type)
    cisco_style = device_type in CISCO_STYLE
    cleaned: list[str] = []
    for line in lines:
        line = line.rstrip()
        stripped = line.strip()
        if not stripped:
            continue
        if cisco_style and stripped == "!":
            continue
        if any(p.match(line) for p in noise):
            continue
        cleaned.append(line)
    return cleaned
