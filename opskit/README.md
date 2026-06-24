# opskit

**One command for the whole suite.** `opskit` is a thin launcher that dispatches to the
five standalone tools in this repo, packaged for installation via `apt`.

```
opskit <command> [args...]
```

| Command | Runs | What it does |
|---------|------|--------------|
| `rotate-pw` | `cpwd.py` | Password rotation across network devices (dry-run by default) |
| `run` | `rcmd.sh` | Parallel SSH command runner → CSV |
| `upgrade` | `mlpm/upgrader.py` | Cross-distro package upgrader (dry-run by default; `--gui` for the Server Manager) |
| `cve` | `cvescan.py` | Agentless CVE / security-update scanner (read-only) |
| `harden` | `hardaudit.py` | Agentless CIS-style hardening scanner (read-only) |
| `sshk` | `sshk.py` | SSH public-key bootstrap across a host fleet |

All arguments after the command are forwarded to the underlying tool unchanged, so every
tool keeps its own flags:

```bash
opskit cve hosts.txt --min-severity important
opskit harden hosts.txt --fail-under 80
opskit run -f hosts.txt -u admin -c uptime
opskit rotate-pw ips.txt --device-type cisco --wet-run
opskit upgrade hosts.txt --wet-run
opskit sshk hosts.txt --ask-pass --gen
opskit help            # full command list
```

All SSH tools accept either a password (interactive prompt) or SSH-key auth
(`--key`, or agent/default keys; `rcmd` uses `-k/--key`).

## How it bundles the tools

The five scripts stay in their own folders as the single canonical copy. `opskit` does
**not** duplicate them in the repo — the dispatcher locates them at runtime and the
Debian package copies them into `/usr/lib/opskit/` at build time.

The dispatcher resolves the tool directory in this order:
1. `$OPSKIT_LIBDIR` (if set)
2. `/usr/lib/opskit` (the `.deb` layout)
3. `/usr/local/lib/opskit` (a `make install` layout)
4. the source repo (sibling folders) — so it also works straight from a checkout

## Build the `.deb`

On a Debian/Ubuntu host, from this directory:

```bash
sudo apt install devscripts debhelper        # build deps, once
chmod +x debian/rules bin/opskit             # ensure both are executable
make deb                                      # → ../opskit_1.0.0_all.deb
```

Then install and use:

```bash
sudo apt install ../opskit_1.0.0_all.deb      # pulls python3-paramiko, sshpass, …
opskit cve hosts.txt
```

`dpkg-buildpackage` reaches into the sibling tool folders (`$(CURDIR)/..`), so build from
inside the repo with all five tools present.

## Install without a `.deb`

For a quick local install (default prefix `/usr/local`):

```bash
sudo make install        # /usr/local/bin/opskit + /usr/local/lib/opskit/
sudo make uninstall
```

## Runtime dependencies

Declared in `debian/control` and pulled automatically by `apt`:
`python3`, `python3-paramiko`, `sshpass`, `openssh-client`; `debsecan` recommended
(used by `cve` on Debian/Ubuntu for per-CVE detail).

## Distributing via an apt repository

The produced `opskit_1.0.0_all.deb` can be served from any apt repo. A common
zero-infra option is an `aptly` or `reprepro` repository hosted on a static web server /
GitHub Pages; users then `apt install opskit` after adding the source. (Out of scope for
this folder — the `.deb` itself is the deliverable.)
