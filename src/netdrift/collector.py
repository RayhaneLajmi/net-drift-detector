"""Fetch running configs: live over SSH with Netmiko, or from local files in --mock mode."""

from __future__ import annotations

import os
from typing import Protocol

from .config import Device

SHOW_COMMANDS = {
    "cisco_ios": "show running-config",
    "cisco_xe": "show running-config",
    "cisco_nxos": "show running-config",
    "arista_eos": "show running-config",
    "juniper_junos": "show configuration | no-more",
    "mikrotik_routeros": "/export",
}


class CollectorError(Exception):
    """A device's config could not be fetched."""


class Collector(Protocol):
    def fetch(self, device: Device) -> str: ...


class MockCollector:
    """Reads each device's `mock_running` file. Used for demos, tests and CI."""

    def fetch(self, device: Device) -> str:
        if device.mock_running is None:
            raise CollectorError(f"{device.name}: no mock_running file set in the inventory")
        try:
            return device.mock_running.read_text(encoding="utf-8")
        except OSError as exc:
            raise CollectorError(f"{device.name}: cannot read {device.mock_running}: {exc.strerror}") from None


class SSHCollector:
    """Connects with Netmiko. Credentials come from environment variables, never from the inventory."""

    def __init__(self, timeout: int = 30):
        self.timeout = timeout

    def fetch(self, device: Device) -> str:
        try:
            from netmiko import ConnectHandler
        except ImportError:
            raise CollectorError('live collection needs Netmiko: pip install "netdrift[ssh]" (or use --mock)') from None

        username = os.environ.get(device.username_env)
        password = os.environ.get(device.password_env)
        if not username or not password:
            raise CollectorError(
                f"{device.name}: set {device.username_env} and {device.password_env} to the SSH credentials"
            )

        params = {
            "device_type": device.device_type,
            "host": device.host,
            "port": device.port,
            "username": username,
            "password": password,
            "conn_timeout": self.timeout,
            "auth_timeout": self.timeout,
            "banner_timeout": self.timeout,
        }
        enable_secret = os.environ.get(device.secret_env) if device.secret_env else None
        if enable_secret:
            params["secret"] = enable_secret

        try:
            with ConnectHandler(**params) as conn:
                if enable_secret:
                    conn.enable()
                output = conn.send_command(SHOW_COMMANDS[device.device_type], read_timeout=self.timeout * 2)
        except Exception as exc:  # Netmiko raises many exception types; report them uniformly
            message = str(exc).strip().splitlines()[0] if str(exc).strip() else ""
            raise CollectorError(f"{device.name} ({device.host}): {type(exc).__name__}: {message}") from None

        if not output or not output.strip():
            raise CollectorError(f"{device.name}: the device returned an empty configuration")
        return output
