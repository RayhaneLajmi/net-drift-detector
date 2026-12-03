"""Command-line interface: `netdrift check | accept | status | history | web | demo`."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from rich.console import Console
from rich.markup import escape
from rich.syntax import Syntax
from rich.table import Table

from . import __version__
from .collector import CollectorError, MockCollector, SSHCollector
from .config import RULE_SEVERITIES, SEVERITIES, ConfigError, Device, load_inventory, load_rules, severity_rank
from .engine import CheckOutcome, run_checks, utc_now
from .notifier import Notifier
from .storage import Store

EXIT_CLEAN, EXIT_DRIFT, EXIT_HIGH_DRIFT, EXIT_COLLECTION_ERROR, EXIT_CONFIG_ERROR = 0, 1, 2, 3, 4

SEVERITY_STYLE = {
    "none": "green",
    "low": "cyan",
    "medium": "yellow",
    "high": "bold red",
    "critical": "bold white on red",
}
KIND_LABEL = {
    "monitoring_started": "monitoring started",
    "drift_detected": "drift detected",
    "drift_changed": "drift changed",
    "drift_resolved": "drift resolved",
    "error": "collection failed",
    "recovered": "reachable again",
    "baseline_accepted": "baseline accepted",
}


def _badge(severity: str) -> str:
    return f"[{SEVERITY_STYLE[severity]}] {severity.upper()} [/]"


def _short_ts(ts: str | None) -> str:
    return ts.replace("T", " ")[:16] + " UTC" if ts else "-"


# --- commands --------------------------------------------------------------------------------

def _select(devices: list[Device], names: list[str] | None) -> list[Device]:
    if not names:
        return devices
    known = {d.name: d for d in devices}
    unknown = [n for n in names if n not in known]
    if unknown:
        raise ConfigError(f"unknown device(s): {', '.join(unknown)} (inventory has: {', '.join(known)})")
    return [known[n] for n in names]


def exit_code(outcomes: list[CheckOutcome]) -> int:
    if any(o.status == "error" for o in outcomes):
        return EXIT_COLLECTION_ERROR
    if any(o.status == "drift" and severity_rank(o.severity) >= severity_rank("high") for o in outcomes):
        return EXIT_HIGH_DRIFT
    if any(o.status == "drift" for o in outcomes):
        return EXIT_DRIFT
    return EXIT_CLEAN


def _print_outcome(console: Console, outcome: CheckOutcome, show_diff: bool) -> None:
    device = outcome.device
    head = f"[bold]{escape(device.name)}[/] [dim]{device.device_type} {escape(device.host)}[/]"
    if outcome.status == "error":
        console.print(f"{head}  [bold magenta] ERROR [/] {escape(outcome.error or '')}")
        return
    if outcome.status == "clean":
        console.print(f"{head}  [bold green] IN SYNC [/] matches the golden baseline")
        return

    result = outcome.result
    assert result is not None
    console.print(f"{head}  {_badge(result.severity)} {escape(outcome.summary())}")
    for change in sorted(result.flagged, key=lambda c: severity_rank(c.severity), reverse=True):
        style = SEVERITY_STYLE[change.severity]
        console.print(
            f"    [{style}]{change.severity.upper():<8}[/] {change.op} {escape(change.context)}"
            f"  [dim]- {escape(change.description or '')}[/]"
        )
    unflagged = len(result.changes) - len(result.flagged)
    if unflagged:
        console.print(f"    [cyan]{'LOW':<8}[/] {unflagged} other change(s) not matched by any rule")
    if show_diff:
        console.print(Syntax(result.redacted_diff, "diff", theme="ansi_dark", background_color="default", word_wrap=True))
    console.print()


def cmd_check(args, console: Console) -> int:
    devices = _select(load_inventory(args.inventory), args.device)
    rules = load_rules(args.rules)
    collector = MockCollector() if args.mock else SSHCollector(timeout=args.timeout)
    store = None if args.no_store else Store(args.db)
    notifier = None
    if not args.no_notify:
        notifier = Notifier.from_env()
        if not notifier.enabled:
            notifier = None

    if not args.json:
        mode = "mock files" if args.mock else "SSH"
        console.print(f"[bold cyan]netdrift[/] checking {len(devices)} device(s) via {mode}\n")

    outcomes = run_checks(devices, collector, rules, store=store, notifier=notifier, workers=args.workers)

    if args.json:
        print(json.dumps([o.to_dict() for o in outcomes], indent=2))
    else:
        for outcome in outcomes:
            _print_outcome(console, outcome, show_diff=not args.no_diff)
        _print_summary(console, outcomes, stored=store is not None)

    for outcome in outcomes:
        for err in outcome.notify_errors:
            console.print(f"[yellow]warning:[/] notification for {escape(outcome.device.name)} failed: {escape(err)}", style=None)
    if store:
        store.close()
    return exit_code(outcomes)


def _print_summary(console: Console, outcomes: list[CheckOutcome], stored: bool) -> None:
    table = Table(title="Summary", title_justify="left", header_style="bold")
    table.add_column("Device")
    table.add_column("Status")
    table.add_column("Severity")
    table.add_column("Changes", justify="right")
    table.add_column("Flagged", justify="right")
    if stored:
        table.add_column("Timeline")
    for o in outcomes:
        status = {"clean": "[green]in sync[/]", "drift": "[red]drift[/]", "error": "[magenta]error[/]"}[o.status]
        row = [
            escape(o.device.name),
            status,
            _badge(o.severity) if o.status == "drift" else "-",
            str(len(o.result.changes)) if o.result else "-",
            str(len(o.result.flagged)) if o.result else "-",
        ]
        if stored:
            row.append(KIND_LABEL.get(o.event["kind"], o.event["kind"]) if o.event else "[dim]no change[/]")
        table.add_row(*row)
    console.print(table)


def cmd_accept(args, console: Console) -> int:
    devices = load_inventory(args.inventory)
    selected = devices if args.all else _select(devices, args.devices)
    if not selected:
        raise ConfigError("name at least one device, or use --all")
    collector = MockCollector() if args.mock else SSHCollector(timeout=args.timeout)
    store = Store(args.db)
    failed = False
    for device in selected:
        try:
            running = collector.fetch(device)
        except CollectorError as exc:
            console.print(f"[magenta]error[/] {escape(str(exc))}")
            failed = True
            continue
        device.baseline.parent.mkdir(parents=True, exist_ok=True)
        device.baseline.write_text(running if running.endswith("\n") else running + "\n", encoding="utf-8", newline="\n")
        store.record_baseline_accepted(
            device.name, utc_now(), f"Running config promoted to golden baseline ({device.baseline.name})"
        )
        console.print(f"[green]accepted[/] {escape(device.name)}: running config saved as {escape(str(device.baseline))}")
    store.close()
    return EXIT_COLLECTION_ERROR if failed else EXIT_CLEAN


def cmd_status(args, console: Console) -> int:
    store = Store(args.db)
    states = store.device_states()
    store.close()
    if not states:
        console.print("No checks recorded yet. Run [bold]netdrift check[/] first.")
        return EXIT_CLEAN
    table = Table(header_style="bold")
    for column in ("Device", "Status", "Severity", "Last checked", "Since", "Last event"):
        table.add_column(column)
    for s in states:
        status = {"clean": "[green]in sync[/]", "drift": "[red]drift[/]", "error": "[magenta]error[/]"}[s["status"]]
        table.add_row(
            escape(s["device"]),
            status,
            _badge(s["severity"]) if s["status"] == "drift" else "-",
            _short_ts(s["last_checked"]),
            _short_ts(s["last_event_ts"]),
            escape(s["last_event_summary"] or ""),
        )
    console.print(table)
    return EXIT_CLEAN


def cmd_history(args, console: Console) -> int:
    store = Store(args.db)
    events = store.events(device=args.device_name, min_severity=args.severity, limit=args.limit)
    store.close()
    if not events:
        console.print("No events yet.")
        return EXIT_CLEAN
    table = Table(header_style="bold")
    for column in ("#", "Time", "Device", "Event", "Severity", "Summary"):
        table.add_column(column)
    for e in events:
        table.add_row(
            str(e["id"]),
            _short_ts(e["ts"]),
            escape(e["device"]),
            KIND_LABEL.get(e["kind"], e["kind"]),
            _badge(e["severity"]) if e["severity"] != "none" else "-",
            escape(e["summary"]),
        )
    console.print(table)
    return EXIT_CLEAN


def cmd_web(args, console: Console) -> int:
    try:
        import uvicorn

        from .web.app import create_app
    except ImportError:
        raise ConfigError('the web UI needs extra packages: pip install "netdrift[web]"') from None
    console.print(f"[bold cyan]netdrift[/] timeline at [link]http://{args.host}:{args.port}[/link]  (database: {escape(args.db)})")
    uvicorn.run(create_app(args.db), host=args.host, port=args.port, log_level="warning")
    return EXIT_CLEAN


def cmd_demo(args, console: Console) -> int:
    from .demo import seed_demo

    db = Path(args.db)
    if db.exists():
        if not args.force:
            raise ConfigError(f"{db} already exists; pass --force to replace it")
        db.unlink()
    store = Store(db)
    count = seed_demo(store, load_inventory(args.inventory), load_rules(args.rules))
    store.close()
    console.print(f"[green]seeded[/] {count} timeline events into {escape(str(db))}")
    console.print(f"View them with: [bold]netdrift --db {escape(str(db))} web[/]")
    return EXIT_CLEAN


# --- parser ----------------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="netdrift",
        description="Detect, classify and track configuration drift on network devices.",
    )
    parser.add_argument("--version", action="version", version=f"netdrift {__version__}")
    parser.add_argument("--inventory", default=os.environ.get("NETDRIFT_INVENTORY", "config/inventory.yaml"),
                        help="inventory file (default: config/inventory.yaml)")
    parser.add_argument("--rules", default=os.environ.get("NETDRIFT_RULES", "config/rules.yaml"),
                        help="severity rules file (default: config/rules.yaml)")
    parser.add_argument("--db", default=os.environ.get("NETDRIFT_DB", "netdrift.db"),
                        help="SQLite history database (default: netdrift.db)")
    sub = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")

    check = sub.add_parser("check", help="compare running configs against the golden baselines")
    check.add_argument("-d", "--device", action="append", help="only check this device (repeatable)")
    check.add_argument("--mock", action="store_true", help="read running configs from mock_running files instead of SSH")
    check.add_argument("--json", action="store_true", help="machine-readable output")
    check.add_argument("--no-diff", action="store_true", help="hide the full unified diff")
    check.add_argument("--no-store", action="store_true", help="do not write to the history database")
    check.add_argument("--no-notify", action="store_true", help="do not send Slack/Discord/email alerts")
    check.add_argument("--workers", type=int, default=8, help="devices checked in parallel (default: 8)")
    check.add_argument("--timeout", type=int, default=30, help="SSH timeout in seconds (default: 30)")
    check.set_defaults(handler=cmd_check)

    accept = sub.add_parser("accept", help="promote a device's running config to its golden baseline")
    accept.add_argument("devices", nargs="*", help="device names")
    accept.add_argument("--all", action="store_true", help="accept every device in the inventory")
    accept.add_argument("--mock", action="store_true", help="take the running config from mock_running files")
    accept.add_argument("--timeout", type=int, default=30)
    accept.set_defaults(handler=cmd_accept)

    status = sub.add_parser("status", help="current state of every device")
    status.set_defaults(handler=cmd_status)

    history = sub.add_parser("history", help="timeline of drift events")
    history.add_argument("device_name", nargs="?", help="only this device")
    history.add_argument("--severity", choices=RULE_SEVERITIES, help="minimum severity")
    history.add_argument("--limit", type=int, default=30)
    history.set_defaults(handler=cmd_history)

    web = sub.add_parser("web", help="serve the drift timeline web UI")
    web.add_argument("--host", default="127.0.0.1")
    web.add_argument("--port", type=int, default=8000)
    web.set_defaults(handler=cmd_web)

    demo = sub.add_parser("demo", help="seed a database with 10 days of sample drift history")
    demo.add_argument("--force", action="store_true", help="replace the database if it exists")
    demo.set_defaults(handler=cmd_demo)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    console = Console(highlight=False)
    try:
        return args.handler(args, console)
    except ConfigError as exc:
        Console(stderr=True, highlight=False).print(f"[bold red]error:[/] {escape(str(exc))}")
        return EXIT_CONFIG_ERROR
    except KeyboardInterrupt:
        return 130


assert set(SEVERITY_STYLE) == set(SEVERITIES)

if __name__ == "__main__":
    sys.exit(main())
