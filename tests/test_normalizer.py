from netdrift.normalizer import normalize


def test_cisco_volatile_headers_and_separators_are_removed():
    raw = (
        "Building configuration...\r\n\r\n"
        "Current configuration : 2418 bytes\r\n"
        "!\r\n"
        "! Last configuration change at 09:14:02 UTC Mon Nov 30 2026 by netops\r\n"
        "! NVRAM config last updated at 09:14:10 UTC Mon Nov 30 2026 by netops\r\n"
        "ntp clock-period 17179861\r\n"
        "hostname core-r1   \r\n"
        "!\r\n"
        "interface Gi0/0\r\n"
        " description uplink\r\n"
    )
    assert normalize(raw, "cisco_ios") == ["hostname core-r1", "interface Gi0/0", " description uplink"]


def test_two_saves_of_the_same_config_normalize_identically():
    a = "! Last configuration change at 09:00:00 UTC Mon Nov 30 2026\nhostname r1\n"
    b = "! Last configuration change at 23:59:59 UTC Wed Dec 2 2026\nhostname r1\n"
    assert normalize(a, "cisco_ios") == normalize(b, "cisco_ios")


def test_mikrotik_header_removed_and_wrapped_lines_joined():
    raw = (
        "# nov/30/2026 09:20:11 by RouterOS 7.16.1\n"
        "# software id = 7KQZ-2L4M\n"
        "# model = RB4011iGS+\n"
        "/ip firewall filter\n"
        'add action=accept chain=input comment="est" \\\n'
        "    connection-state=established,related\n"
    )
    assert normalize(raw, "mikrotik_routeros") == [
        "# model = RB4011iGS+",
        "/ip firewall filter",
        'add action=accept chain=input comment="est" connection-state=established,related',
    ]


def test_mikrotik_wrapped_and_unwrapped_forms_are_equal():
    wrapped = "/ip service\nset winbox \\\n    address=192.168.88.0/24\n"
    flat = "/ip service\nset winbox address=192.168.88.0/24\n"
    assert normalize(wrapped, "mikrotik_routeros") == normalize(flat, "mikrotik_routeros")


def test_junos_commit_header_removed():
    raw = "## Last commit: 2026-11-30 09:30:12 UTC by netops\nversion 21.4R3.15;\n"
    assert normalize(raw, "juniper_junos") == ["version 21.4R3.15;"]


def test_bang_lines_are_kept_for_non_cisco_platforms():
    assert normalize("!\nfoo\n", "juniper_junos") == ["!", "foo"]
