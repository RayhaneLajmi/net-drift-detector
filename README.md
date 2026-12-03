# netdrift: network configuration drift detector

[![CI](https://github.com/RayhaneLajmi/net-drift-detector/actions/workflows/ci.yml/badge.svg)](https://github.com/RayhaneLajmi/net-drift-detector/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%20|%203.11%20|%203.12%20|%203.13-3776AB?logo=python&logoColor=white)
![License](https://img.shields.io/badge/license-MIT-green)

Someone opened Telnet on a core router "just for a minute", or added a temporary firewall rule during an outage and
forgot it. **netdrift** catches that. It pulls the running config from each device, compares it with a
**golden baseline**, and reports every difference graded by risk: a changed interface description is `LOW`, a new
admin account is `CRITICAL`. Alerts go to Slack, Discord or email, and every incident lands on a timeline.

It supports **Cisco IOS / IOS-XE / NX-OS, Arista EOS, Juniper Junos and MikroTik RouterOS**.

![Drift timeline web UI](docs/timeline.png)

## Try it in 30 seconds (no lab needed)

```bash
git clone https://github.com/RayhaneLajmi/net-drift-detector.git
cd net-drift-detector
pip install -e .
netdrift check --mock
```

`--mock` reads "running" configs from [`mock_configs/`](mock_configs) instead of opening SSH sessions. They were drifted
on purpose:

```text
core-r1 cisco_ios 192.168.10.1   CRITICAL  8 changes, 6 flagged
    CRITICAL + username support privilege 15 secret 9 <redacted>  - Local user account added, removed or changed
    CRITICAL + line vty 0 4 > transport input ssh telnet  - Telnet (cleartext management) enabled
    HIGH     + ip access-list extended EDGE-IN > permit tcp any host 203.0.113.2 eq 23  - Firewall rule or ACL changed
    HIGH     + snmp-server community <redacted> RO  - SNMP access changed
    HIGH     - line vty 0 4 > transport input ssh  - Remote management lines (VTY) changed
    MEDIUM   - logging host 10.20.0.50  - Logging or time source changed (affects the audit trail)
    LOW      2 other change(s) not matched by any rule

edge-fw1 mikrotik_routeros 192.168.10.2   CRITICAL  3 changes, 3 flagged
    CRITICAL + /ip service > set telnet disabled=no  - Telnet (cleartext management) enabled
    HIGH     + /ip firewall filter > add action=accept chain=input comment="temp winbox from anywhere" dst-port=8291 ...
    MEDIUM   - /ip service > set telnet disabled=yes  - Management service settings changed

branch-r2 juniper_junos 10.30.0.2   IN SYNC  matches the golden baseline
```

`branch-r2`'s running config has a different `## Last commit:` timestamp from its baseline, but that is noise, not
drift, so it reports **in sync**. A colour unified diff is printed under each drifted device (`--no-diff` hides it).

To see the timeline UI with 10 days of sample history:

```bash
pip install -e ".[web]"
netdrift --db demo.db demo
netdrift --db demo.db web        # http://127.0.0.1:8000
```

## How it works

```
inventory.yaml ─┐
                ▼
  collector ──► normalizer ──► differ ──► storage (SQLite) ──► notifier (Slack / Discord / email)
  SSH or mock   strip noise    diff +     snapshots, state,     only when the state changes
                               classify   event timeline        │
                                                                └──► web timeline (FastAPI)
```

| Stage | What it does, and why it matters |
|---|---|
| **Collect** | Netmiko over SSH, run in parallel across devices. Credentials come from environment variables, never from the inventory. One unreachable device is reported as an error and doesn't stop the run. |
| **Normalize** | Removes the volatile lines routers add on every save (`! Last configuration change at…`, `Current configuration : N bytes`, RouterOS export headers, Junos commit stamps), drops `!` separators, and re-joins RouterOS lines wrapped with `\`. Without this, every check would be a false alarm. |
| **Diff + classify** | Works out which **section** each changed line belongs to (indentation for Cisco/Arista, `{ }` for Junos, `/menu` headers for RouterOS). Rules match the line **or any parent section**, so `^line vty` also catches `transport input telnet` inside it. The most severe matching rule wins; unmatched changes are `LOW`. |
| **Redact** | Password hashes, enable secrets, SNMP communities and RouterOS `password=` values are masked before anything is printed, stored or sent. The comparison still uses the real values, so a rotated password still shows up as drift. |
| **Store** | SQLite keeps config snapshots (deduplicated by hash), each device's current state and an **event timeline**. An event is written only when the state changes: drift appears, the drift changes, it's resolved, the device becomes unreachable or comes back. |
| **Notify** | Alerts go out only for new events, so a check every 5 minutes doesn't spam the channel with the same drift. |

## Configuration

**[`config/inventory.yaml`](config/inventory.yaml)**: the devices to watch. Paths are relative to the inventory file.

```yaml
devices:
  - name: core-r1
    host: 192.168.10.1
    device_type: cisco_ios          # cisco_ios, cisco_xe, cisco_nxos, arista_eos, juniper_junos, mikrotik_routeros
    baseline: ../baselines/core-r1.cfg
    mock_running: ../mock_configs/core-r1.cfg   # optional, used by --mock
    # port: 22
    # username_env: CORE_SSH_USER    # per-device credentials (default NETDRIFT_USERNAME / NETDRIFT_PASSWORD)
    # password_env: CORE_SSH_PASSWORD
    # secret_env: CORE_ENABLE_SECRET # enable secret, if the device needs one
```

**[`config/rules.yaml`](config/rules.yaml)**: which changes matter. Any change that no rule matches is `LOW`.

```yaml
rules:
  - id: telnet-enabled
    pattern: 'transport input .*telnet|^telnet;?$|^set telnet disabled=no'
    severity: critical               # low | medium | high | critical
    description: Telnet (cleartext management) enabled
```

The shipped rules cover Telnet, local accounts, AAA/enable, ACLs/firewall, VTY lines, SNMP, routing, management
services, logging and NTP, for all supported platforms.

**Environment variables**

| Variable | Purpose |
|---|---|
| `NETDRIFT_USERNAME`, `NETDRIFT_PASSWORD` | SSH credentials (default for all devices) |
| `NETDRIFT_SLACK_WEBHOOK`, `NETDRIFT_DISCORD_WEBHOOK` | Incoming-webhook URLs (`https://` only) |
| `NETDRIFT_SMTP_HOST`, `_PORT`, `_USER`, `_PASSWORD`, `_FROM`, `_TO`, `_STARTTLS` | Email alerts (`_TO` is comma-separated) |
| `NETDRIFT_NOTIFY_MIN_SEVERITY` | Minimum drift severity to alert on (default `low`). Errors and resolutions are always sent. |
| `NETDRIFT_INVENTORY`, `NETDRIFT_RULES`, `NETDRIFT_DB` | Defaults for `--inventory`, `--rules`, `--db` |

## Commands

| Command | |
|---|---|
| `netdrift check [--mock] [-d DEVICE] [--json] [--no-diff] [--no-notify] [--no-store]` | Compare every device (or the `-d` ones) with its baseline |
| `netdrift accept DEVICE… \| --all [--mock]` | Approve a change: save the current running config as the new golden baseline |
| `netdrift status` | Current state of every device |
| `netdrift history [DEVICE] [--severity high]` | Timeline of events in the terminal |
| `netdrift web [--host] [--port]` | Timeline web UI and JSON API (`/api/docs`) |
| `netdrift demo [--force]` | Seed a database with 10 days of sample history |

**Exit codes** (for cron jobs and CI pipelines): `0` all in sync · `1` drift (low/medium) · `2` drift (high/critical) ·
`3` a device could not be checked · `4` configuration error.

## Running against real devices

```bash
pip install -e ".[ssh]"
export NETDRIFT_USERNAME=netops NETDRIFT_PASSWORD='...'
netdrift accept --all          # first run: record today's configs as the golden baselines
netdrift check                 # later runs: report anything that changed
```

For a free lab, use GNS3, EVE-NG or [Containerlab](https://containerlab.dev) (FRR/cEOS images), or Cisco DevNet's
always-on IOS XE sandbox.

**On a schedule:** run it from cron (`*/30 * * * * cd /opt/netdrift && netdrift check --no-diff`), Windows Task
Scheduler, or the example [GitHub Actions workflow](.github/workflows/scheduled-check.yml). That workflow uses a
self-hosted runner, because GitHub's cloud runners can't reach a private network.

## Development

```bash
pip install -e ".[dev,web]"
pytest
```

62 tests cover normalization per vendor, section detection, rule classification, secret redaction, the state machine
that turns checks into events, notifications (with HTTP mocked), the CLI end to end and the web API. CI runs them on
Python 3.10–3.13, then runs `netdrift check --mock` and expects it to detect the planted drift.

```
src/netdrift/
├── collector.py    SSH (Netmiko) and mock collectors
├── normalizer.py   per-vendor noise removal
├── differ.py       diff, section paths, rule classification
├── redact.py       secret masking
├── storage.py      SQLite snapshots, device state, event timeline
├── notifier.py     Slack / Discord / SMTP
├── engine.py       runs checks in parallel and wires everything together
├── demo.py         sample history generator
├── cli.py          the `netdrift` command
└── web/            FastAPI app + single-page timeline UI
```

## License

MIT
