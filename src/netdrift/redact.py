"""Mask secrets (passwords, hashes, SNMP communities) before anything is stored, printed or sent.

Drift detection itself runs on the real text, so a rotated password still counts as a change;
only what leaves the comparison is redacted.
"""

from __future__ import annotations

import re

MASK = "<redacted>"

_RULES: list[tuple[re.Pattern[str], str]] = [
    # Cisco / Arista / Junos style: "secret 9 $9$...", "password 7 0822...", 'encrypted-password "$6$..."'
    (
        re.compile(
            r"(\b(?:password|secret|key-string|pre-shared-key|authentication-key|md5|isakmp key)\s+)(\d+\s+)?(\S+)",
            re.IGNORECASE,
        ),
        r"\g<1>\g<2>" + MASK,
    ),
    (re.compile(r"(\bsnmp-server community\s+)(\S+)", re.IGNORECASE), r"\g<1>" + MASK),
    # RouterOS style: password=..., secret="..."
    (
        re.compile(
            r"(\b(?:password|secret|passphrase|authentication-key|pre-shared-key|auth-key)=)(\"[^\"]*\"|\S+)",
            re.IGNORECASE,
        ),
        r"\g<1>" + MASK,
    ),
]


def redact_line(line: str) -> str:
    for pattern, replacement in _RULES:
        line = pattern.sub(replacement, line)
    return line


def redact_text(text: str) -> str:
    return "\n".join(redact_line(line) for line in text.split("\n"))
