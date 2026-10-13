# cvescan

Agentless **CVE / security-update scanner** for a fleet of Unix hosts.

`cvescan.py` connects over SSH and asks each host's *native* package manager which
security updates / CVEs it already knows about. It uses **vendor-curated data** — the
same source `dnf`, `zypper` and Debian's security team publish — so results are accurate
and require **no external CVE database, no API key, and no agent** on the targets.

It is the read-only sibling of the other tools in this folder: same host-list format as
[`rcmd`](../rcmd/) and [`cpwd`](../cpwd/), `paramiko` + `ThreadPoolExecutor` like `cpwd`,
TXT + JSON reports like `cpwd`, and Nagios-compatible exit codes like `rcmd`.

## Safety

**Strictly read-only.** It never runs `apt-get update`, never installs anything, never
changes configuration. Every query is a `list`/`updateinfo` command that works as a
non-root user on each supported distro.

## Install

```bash
pip install paramiko
```

## Usage

```bash
python cvescan.py host_list.txt --user admin --key ~/.ssh/id_ed25519
python cvescan.py host_list.txt --ask-pass --workers 16 --min-severity important
```

`host_list.txt` — one host/IP per line; blank lines and `#` comments are ignored.

### Options

| Flag | Default | Description |
|------|---------|-------------|
| `--user USER` | current user | SSH username |
| `--ask-pass` | off | Prompt for an SSH password (default: key/agent auth) |
| `--key KEYFILE` | — | Private key file |
| `--port PORT` | `22` | SSH port |
| `--workers N` | `8` | Parallel SSH connections |
| `--min-severity LEVEL` | `low` | Report findings `>=` `low\|moderate\|important\|critical` |
| `--log-file FILE` | — | Tee logs to a file |
| `--accept-new-hostkeys` | off | Trust host keys not yet in `~/.ssh/known_hosts` (changed keys are still refused) |
| `--output FILE` | `cve_report.txt` | TXT report path (JSON written alongside) |

> **Host keys.** Servers must already be in `~/.ssh/known_hosts` (e.g. `ssh-keyscan host >> ~/.ssh/known_hosts`, after checking the fingerprint). For a first run against new hosts pass `--accept-new-hostkeys`: unknown keys are trusted, but a key that **changed** is always refused — that is what stops a man-in-the-middle.

## Supported platforms

Distro family is auto-detected from `/etc/os-release`:

| Family | Detected IDs | Query used | CVE IDs? |
|--------|--------------|------------|----------|
| RHEL | rhel, fedora, centos, rocky, alma, ol, amzn | `dnf\|yum updateinfo list cves` | yes |
| SUSE | suse, sles, opensuse | `zypper list-patches --cve` | yes |
| Debian | debian, ubuntu, mint, raspbian | `debsecan` if present, else apt security-pocket | yes with `debsecan` |

> On Debian/Ubuntu, install `debsecan` on the targets for per-CVE detail. Without it,
> `cvescan` falls back to reporting packages upgradable from the `-security` pocket
> (actionable, but without individual CVE IDs).

## Output

- **`cve_report.txt`** — human-readable: fleet summary, severity tally, hosts sorted
  worst-first with their findings, clean hosts, and hosts that could not be scanned.
- **`cve_report.json`** — full structured data for pipelines/dashboards.

## Exit codes (Nagios-compatible)

| Code | Meaning |
|------|---------|
| `0` OK | no security updates pending anywhere |
| `1` WARNING | only low/moderate findings (or scan errors alongside healthy hosts) |
| `2` ERROR | at least one important/critical finding |
| `3` UNKNOWN | no findings, but one or more hosts could not be scanned |
