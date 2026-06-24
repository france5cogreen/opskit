# mlpm — multi-linux package manager

Cross-distro **package upgrader** across a host fleet (`upgrader.py`). SSH into each host,
detect the distribution and upgrade packages with the native manager — or install local
`.deb` files. It also keeps the original **Server Manager GUI** for editing `servers.json`,
now opened only on demand with `--gui`.

Same conventions as the rest of the suite: host-list file **or** `servers.json` as targets,
`paramiko` + `ThreadPoolExecutor`, TXT + JSON reports, Nagios-compatible exit codes, and
**dry-run by default** (like `cpwd`).

## Install

```bash
pip install paramiko        # tkinter is only needed for --gui
```

## Usage

```bash
python3 upgrader.py hosts.txt                 # DRY-RUN: list what would be upgraded
python3 upgrader.py hosts.txt --wet-run       # actually upgrade
python3 upgrader.py servers.json --wet-run    # targets from servers.json
python3 upgrader.py hosts.txt --deb ./debs/   # install local .deb files (Debian/Ubuntu)
python3 upgrader.py --gui                      # open the Server Manager GUI
```

`hosts.txt` — one host/IP per line (`#` comments ignored) — or a `servers.json` list of
`{"ip", "username", "description"}` (per-host `username` overrides `--user`).

### Options

| Flag | Default | Description |
|------|---------|-------------|
| `--wet-run` | off (dry-run) | Apply upgrades for real |
| `--deb PATH` | — | A `.deb` file or directory of `.deb` files to install (Debian-family) |
| `--user USER` | current user | SSH username (overridden by `servers.json`) |
| `--ask-pass` | off | Prompt for an SSH password (default: key/agent auth) |
| `--key KEYFILE` | — | SSH private key file |
| `--port PORT` | `22` | SSH port |
| `--workers N` | `8` | Parallel SSH connections |
| `--ask-become-pass` | off | Prompt for a sudo password (for non-root SSH users) |
| `--gui` | off | Open the Server Manager GUI instead of the CLI |
| `--log-file FILE` | — | Tee logs to a file |
| `--output FILE` | `upgrade_report.txt` | TXT report path (JSON written alongside) |

## Supported package managers

Distro family is auto-detected from `/etc/os-release`:

| Family | Manager | List (dry-run) | Apply (`--wet-run`) |
|--------|---------|----------------|---------------------|
| Debian/Ubuntu | `apt` | `apt list --upgradable` | `apt-get update && apt-get -y upgrade` |
| RHEL/Fedora/Rocky/Alma | `dnf`/`yum` | `… check-update` | `dnf -y upgrade` |
| SUSE/openSUSE | `zypper` | `zypper list-updates` | `zypper -n up` |
| Arch/Manjaro | `pacman` | `pacman -Qu` | `pacman -Syu --noconfirm` |
| Alpine | `apk` | `apk -u list` | `apk update && apk upgrade` |

`--wet-run` needs root: the SSH user must be root or have sudo (ideally passwordless; use
`--ask-become-pass` otherwise). `--deb` uploads the files via SFTP and installs them with
`dpkg -i` + `apt-get -f -y install`.

## GUI

`--gui` opens the tkinter **Server Manager**: add / update / delete entries in
`servers.json` and check per-host reachability. (SSH-key bootstrap is no longer done here —
it now lives in the [`sshk`](../sshk/) tool.)

## Exit codes (Nagios-compatible)

| Code | Meaning |
|------|---------|
| `0` OK | nothing to upgrade / all upgrades applied cleanly |
| `1` WARNING | updates pending (dry-run) or non-fatal issues |
| `2` ERROR | an upgrade failed on at least one host |
| `3` UNKNOWN | nothing evaluated, but one or more hosts could not be reached |
