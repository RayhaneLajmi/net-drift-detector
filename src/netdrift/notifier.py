"""Send drift events to Slack, Discord and/or email.

Every channel is configured through environment variables so webhook URLs and SMTP
passwords never end up in the repository.
"""

from __future__ import annotations

import json
import os
import smtplib
import urllib.request
from dataclasses import dataclass
from email.message import EmailMessage

from .config import RULE_SEVERITIES, severity_rank

KIND_TITLES = {
    "drift_detected": "Config drift detected",
    "drift_changed": "Config drift changed",
    "drift_resolved": "Drift resolved",
    "error": "Config collection failed",
    "recovered": "Device reachable again",
}
_DRIFT_KINDS = {"drift_detected", "drift_changed"}
_ALWAYS_KINDS = {"drift_resolved", "error", "recovered"}

DISCORD_LIMIT = 2000


@dataclass(frozen=True)
class SmtpSettings:
    host: str
    port: int
    sender: str
    recipients: tuple[str, ...]
    username: str | None = None
    password: str | None = None
    starttls: bool = True


def format_message(event: dict, max_diff: int = 1500) -> tuple[str, str]:
    """Return (title, markdown body) for an event."""
    title = KIND_TITLES.get(event["kind"], event["kind"])
    severity = event["severity"]
    title = f"[{severity.upper()}] {event['device']}: {title}" if severity != "none" else f"{event['device']}: {title}"

    lines = [event["summary"]]
    flagged = [c for c in event.get("changes") or [] if c.get("rule_id")]
    for change in flagged[:8]:
        lines.append(f"{change['op']} {change['context']}  ({change['severity']}: {change['description']})")
    if len(flagged) > 8:
        lines.append(f"... and {len(flagged) - 8} more flagged change(s)")

    diff = event.get("diff")
    if diff:
        snippet = diff if len(diff) <= max_diff else diff[:max_diff].rsplit("\n", 1)[0] + "\n... (diff truncated)"
        lines.append("```diff\n" + snippet + "\n```")
    return title, "\n".join(lines)


class Notifier:
    def __init__(
        self,
        slack_webhook: str | None = None,
        discord_webhook: str | None = None,
        smtp: SmtpSettings | None = None,
        min_severity: str = "low",
        timeout: float = 10,
    ):
        for name, url in (("Slack", slack_webhook), ("Discord", discord_webhook)):
            if url and not url.startswith("https://"):
                raise ValueError(f"{name} webhook URL must start with https://")
        if min_severity not in RULE_SEVERITIES:
            raise ValueError(f"min_severity must be one of {', '.join(RULE_SEVERITIES)}")
        self.slack_webhook = slack_webhook
        self.discord_webhook = discord_webhook
        self.smtp = smtp
        self.min_severity = min_severity
        self.timeout = timeout

    @classmethod
    def from_env(cls) -> Notifier:
        env = os.environ
        smtp = None
        if env.get("NETDRIFT_SMTP_HOST") and env.get("NETDRIFT_SMTP_TO"):
            smtp = SmtpSettings(
                host=env["NETDRIFT_SMTP_HOST"],
                port=int(env.get("NETDRIFT_SMTP_PORT", "587")),
                sender=env.get("NETDRIFT_SMTP_FROM") or env.get("NETDRIFT_SMTP_USER") or "netdrift@localhost",
                recipients=tuple(a.strip() for a in env["NETDRIFT_SMTP_TO"].split(",") if a.strip()),
                username=env.get("NETDRIFT_SMTP_USER"),
                password=env.get("NETDRIFT_SMTP_PASSWORD"),
                starttls=env.get("NETDRIFT_SMTP_STARTTLS", "1") != "0",
            )
        return cls(
            slack_webhook=env.get("NETDRIFT_SLACK_WEBHOOK") or None,
            discord_webhook=env.get("NETDRIFT_DISCORD_WEBHOOK") or None,
            smtp=smtp,
            min_severity=env.get("NETDRIFT_NOTIFY_MIN_SEVERITY", "low").lower(),
        )

    @property
    def enabled(self) -> bool:
        return bool(self.slack_webhook or self.discord_webhook or self.smtp)

    def should_notify(self, event: dict) -> bool:
        if event["kind"] in _ALWAYS_KINDS:
            return True
        if event["kind"] in _DRIFT_KINDS:
            return severity_rank(event["severity"]) >= severity_rank(self.min_severity)
        return False

    def send(self, event: dict) -> list[str]:
        """Deliver an event to every configured channel. Returns one message per failed channel."""
        if not self.should_notify(event):
            return []
        errors = []
        for name, deliver in (
            ("slack", self._slack if self.slack_webhook else None),
            ("discord", self._discord if self.discord_webhook else None),
            ("email", self._email if self.smtp else None),
        ):
            if deliver is None:
                continue
            try:
                deliver(event)
            except Exception as exc:  # one broken channel must not stop the others
                errors.append(f"{name}: {type(exc).__name__}: {exc}")
        return errors

    # --- channels ----------------------------------------------------------------------------

    def _post_json(self, url: str, payload: dict) -> None:
        request = urllib.request.Request(
            url,
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json", "User-Agent": "netdrift"},
            method="POST",
        )
        with urllib.request.urlopen(request, timeout=self.timeout) as response:
            response.read()

    def _slack(self, event: dict) -> None:
        title, body = format_message(event, max_diff=2500)
        self._post_json(self.slack_webhook, {"text": f"*{title}*\n{body}"})  # type: ignore[arg-type]

    def _discord(self, event: dict) -> None:
        title, body = format_message(event, max_diff=1200)
        content = f"**{title}**\n{body}"
        if len(content) > DISCORD_LIMIT:
            title, body = format_message({**event, "diff": None})
            content = f"**{title}**\n{body}"[: DISCORD_LIMIT - 20] + "\n... (truncated)"
        self._post_json(self.discord_webhook, {"content": content})  # type: ignore[arg-type]

    def _email(self, event: dict) -> None:
        assert self.smtp is not None
        title, body = format_message(event, max_diff=20000)
        message = EmailMessage()
        message["Subject"] = f"netdrift: {title}"
        message["From"] = self.smtp.sender
        message["To"] = ", ".join(self.smtp.recipients)
        message.set_content(body)
        with smtplib.SMTP(self.smtp.host, self.smtp.port, timeout=self.timeout) as client:
            if self.smtp.starttls:
                client.starttls()
            if self.smtp.username and self.smtp.password:
                client.login(self.smtp.username, self.smtp.password)
            client.send_message(message)
