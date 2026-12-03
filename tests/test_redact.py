import pytest

from netdrift.redact import redact_line, redact_text


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        ("enable secret 9 $9$abc", "enable secret 9 <redacted>"),
        ("username ops privilege 15 secret 9 $9$abc", "username ops privilege 15 secret 9 <redacted>"),
        (" password 7 0822455D0A16", " password 7 <redacted>"),
        ("snmp-server community N3tR0-m0n RO MGMT", "snmp-server community <redacted> RO MGMT"),
        (' encrypted-password "$6$abc$def";', " encrypted-password <redacted>"),
        ("add name=vpn password=Sup3r!", "add name=vpn password=<redacted>"),
        ('set wifi1 wpa2-pre-shared-key="my key"', "set wifi1 wpa2-pre-shared-key=<redacted>"),
        ("service password-encryption", "service password-encryption"),
        ("hostname core-r1", "hostname core-r1"),
    ],
)
def test_redact_line(line, expected):
    assert redact_line(line) == expected


def test_redact_text_keeps_line_structure():
    text = "-enable secret 9 $9$x\n+hostname r1"
    assert redact_text(text) == "-enable secret 9 <redacted>\n+hostname r1"
