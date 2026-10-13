# sshk

**SSH public-key bootstrap** across a host fleet. Appends your public key to each host's
`~/.ssh/authorized_keys` so that key-based auth works everywhere afterwards.

This is the standalone, fleet-wide replacement for `ssh-copy-id` (it used to live inside
the old `mlpm` GUI). It runs over a plain `paramiko` session — **no `sshpass`, no
`ssh-copy-id`** — and is **idempotent**: the key is never added twice.

Same conventions as the rest of the suite: same targets format as `mlpm` (host-list file
**or** `servers.json`), `ThreadPoolExecutor`, TXT + JSON reports, Nagios-compatible exit
codes.

## Install

```bash
pip install paramiko
```

## Usage

Typically you bootstrap with password auth (you don't have key access yet):

```bash
python3 sshk.py hosts.txt --ask-pass            # push ~/.ssh/id_*.pub using a password
python3 sshk.py servers.json --ask-pass --gen   # generate an ed25519 key first if none exists
python3 sshk.py hosts.txt --pubkey ~/.ssh/work.pub --ask-pass
```

`hosts.txt` — one host/IP per line (`#` comments ignored) — or a `servers.json` list of
`{"ip", "username", "description"}` (the per-host `username` overrides `--user`).

### Options

| Flag | Default | Description |
|------|---------|-------------|
| `--pubkey FILE` | `~/.ssh/id_ed25519.pub` or `id_rsa.pub` | Public key to install |
| `--gen` | off | Generate an ed25519 keypair if no public key is found |
| `--user USER` | current user | SSH username (overridden by `servers.json`) |
| `--ask-pass` | off | Prompt for an SSH password (the usual bootstrap path) |
| `--key KEYFILE` | — | Authenticate with an existing private key instead |
| `--port PORT` | `22` | SSH port |
| `--workers N` | `8` | Parallel SSH connections |
| `--log-file FILE` | — | Tee logs to a file |
| `--accept-new-hostkeys` | off | Trust host keys not yet in `~/.ssh/known_hosts` (changed keys are still refused) |
| `--output FILE` | `sshk_report.txt` | TXT report path (JSON written alongside) |

> **Host keys.** Servers must already be in `~/.ssh/known_hosts` (e.g. `ssh-keyscan host >> ~/.ssh/known_hosts`, after checking the fingerprint). For a first run against new hosts pass `--accept-new-hostkeys`: unknown keys are trusted, but a key that **changed** is always refused — that is what stops a man-in-the-middle.

## Exit codes (Nagios-compatible)

| Code | Meaning |
|------|---------|
| `0` OK | key present on every reachable host |
| `1` WARNING | some hosts could not be processed |
| `2` ERROR | the key could not be installed on at least one host |
| `3` UNKNOWN | nothing done, but one or more hosts could not be reached |
