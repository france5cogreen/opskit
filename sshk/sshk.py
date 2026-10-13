"""
sshk.py — SSH public-key bootstrap across a host fleet

USAGE:
    python3 sshk.py <targets> [--pubkey FILE] [--gen] [auth/options]

TARGETS:
    A host-list file (one host/IP per line, '#' comments ignored) OR a servers.json
    file (a JSON list of {"ip", "username", "description"}). With servers.json the
    per-host username overrides --user.

WHAT IT DOES:
    Connects to each host and appends your SSH *public* key to the remote
    ~/.ssh/authorized_keys (idempotently — it is never added twice), creating ~/.ssh
    with correct permissions. This replaces ssh-copy-id and needs no sshpass: it runs
    over a plain paramiko session. Typically you bootstrap with --ask-pass (password
    auth), after which key auth works everywhere.

OPTIONS:
    <targets>            Host-list file or servers.json
    --pubkey FILE        Public key to install (default: ~/.ssh/id_ed25519.pub or id_rsa.pub)
    --gen                Generate an ed25519 keypair if no public key is found
    --user USER          SSH username (default: current user; overridden by servers.json)
    --ask-pass           Prompt for an SSH password (default: key/agent auth)
    --key KEYFILE        SSH private key file to authenticate with
    --port PORT          SSH port (default: 22)
    --workers N          Parallel SSH connections (default: 8)
    --log-file FILE      Save log to file
    --output FILE        Report file (default: sshk_report.txt; JSON alongside)
    -h / --help          Show this help

EXIT CODES (Nagios-compatible):
    0 OK        key present on every reachable host
    1 WARNING   some hosts could not be processed
    2 ERROR     the key could not be installed on at least one host
    3 UNKNOWN   nothing done, but one or more hosts could not be reached
"""

import sys
import os
import json
import getpass
import logging
import argparse
import socket
import subprocess
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed

import paramiko


EXIT_OK, EXIT_WARNING, EXIT_ERROR, EXIT_UNKNOWN = 0, 1, 2, 3

_TCP_TIMEOUT = 5
_SSH_TIMEOUT = 12

# Host-key policy. By default the server key must already be in
# ~/.ssh/known_hosts (like ssh StrictHostKeyChecking=yes). --accept-new-hostkeys
# trusts keys seen for the first time (OpenSSH "accept-new"); a key that
# CHANGED is refused either way. AutoAddPolicy without known_hosts used to
# accept any key, i.e. any man-in-the-middle.
ACCEPT_NEW_HOSTKEYS = False
_CMD_TIMEOUT = 20


# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------

def setup_logging(log_file=None):
    logger = logging.getLogger("sshk")
    logger.handlers.clear()
    logger.setLevel(logging.DEBUG)
    fmt = logging.Formatter("%(asctime)s [%(levelname)s] %(message)s", datefmt="%Y-%m-%d %H:%M:%S")
    ch = logging.StreamHandler(sys.stdout)
    ch.setLevel(logging.INFO)
    ch.setFormatter(fmt)
    logger.addHandler(ch)
    if log_file:
        fh = logging.FileHandler(log_file, encoding="utf-8")
        fh.setLevel(logging.DEBUG)
        fh.setFormatter(fmt)
        logger.addHandler(fh)
    return logger

log = setup_logging()


# ---------------------------------------------------------------------------
# Public key discovery / generation
# ---------------------------------------------------------------------------

def find_pubkey(explicit, generate):
    if explicit:
        if not os.path.isfile(explicit):
            raise FileNotFoundError(f"Public key not found: {explicit}")
        return explicit

    ssh_dir = os.path.expanduser("~/.ssh")
    for name in ("id_ed25519.pub", "id_rsa.pub", "id_ecdsa.pub"):
        cand = os.path.join(ssh_dir, name)
        if os.path.isfile(cand):
            return cand

    if generate:
        os.makedirs(ssh_dir, exist_ok=True)
        priv = os.path.join(ssh_dir, "id_ed25519")
        log.info("No public key found — generating an ed25519 keypair at %s", priv)
        subprocess.run(["ssh-keygen", "-t", "ed25519", "-N", "", "-f", priv], check=True)
        return priv + ".pub"

    raise FileNotFoundError(
        "No public key found in ~/.ssh (id_ed25519.pub / id_rsa.pub). "
        "Pass --pubkey FILE or --gen to create one.")


# ---------------------------------------------------------------------------
# SSH helpers
# ---------------------------------------------------------------------------

def host_reachable(host, port):
    try:
        with socket.create_connection((host, port), timeout=_TCP_TIMEOUT):
            return True
    except OSError:
        return False


def ssh_connect(host, port, username, password, key_filename):
    client = paramiko.SSHClient()
    client.load_system_host_keys()
    client.set_missing_host_key_policy(
        paramiko.AutoAddPolicy() if ACCEPT_NEW_HOSTKEYS else paramiko.RejectPolicy())
    client.connect(
        hostname=host, port=port, username=username,
        password=password, key_filename=key_filename,
        look_for_keys=(password is None), allow_agent=(password is None),
        timeout=_SSH_TIMEOUT, banner_timeout=_SSH_TIMEOUT, auth_timeout=_SSH_TIMEOUT,
    )
    return client


def run_remote(client, cmd):
    stdin, stdout, stderr = client.exec_command(cmd, timeout=_CMD_TIMEOUT)
    out = stdout.read().decode("utf-8", "replace")
    err = stderr.read().decode("utf-8", "replace")
    rc = stdout.channel.recv_exit_status()
    return rc, out, err


def _shquote(s):
    return "'" + s.replace("'", "'\\''") + "'"


# ---------------------------------------------------------------------------
# Per-host bootstrap
# ---------------------------------------------------------------------------

def install_key(target, port, password, key_filename, pubkey_line):
    host = target["host"]
    user = target["user"]
    result = {"host": host, "user": user, "status": "",
              "timestamp": datetime.now().isoformat()}

    if not host_reachable(host, port):
        result["status"] = "unreachable"
        log.warning("[%s] ✗ unreachable (tcp/%d)", host, port)
        return result

    try:
        client = ssh_connect(host, port, user, password, key_filename)
    except paramiko.AuthenticationException:
        result["status"] = "auth_failed"
        log.warning("[%s] ✗ auth_failed", host)
        return result
    except Exception as exc:
        result["status"] = f"connect_error: {exc}"
        log.error("[%s] ✗ connect_error: %s", host, exc)
        return result

    try:
        quoted = _shquote(pubkey_line)
        # Idempotent: only append if the exact line is not already present.
        cmd = (
            "set -e; mkdir -p ~/.ssh; chmod 700 ~/.ssh; "
            "touch ~/.ssh/authorized_keys; chmod 600 ~/.ssh/authorized_keys; "
            f"if grep -qxF {quoted} ~/.ssh/authorized_keys; then echo PRESENT; "
            f"else echo {quoted} >> ~/.ssh/authorized_keys; echo ADDED; fi"
        )
        rc, out, err = run_remote(client, cmd)
        token = out.strip().splitlines()[-1] if out.strip() else ""
        if rc != 0:
            result["status"] = "error"
            result["detail"] = (err or out).strip()[:200]
            log.error("[%s] ✗ error: %s", host, result.get("detail"))
        elif token == "ADDED":
            result["status"] = "ok_added"
            log.info("[%s] ✓ key added", host)
        elif token == "PRESENT":
            result["status"] = "already_present"
            log.info("[%s] ✓ key already present", host)
        else:
            result["status"] = "error"
            result["detail"] = out.strip()[:200]
            log.error("[%s] ✗ unexpected output: %s", host, out.strip()[:120])
        return result
    except Exception as exc:
        result["status"] = f"error: {exc}"
        log.error("[%s] ✗ error: %s", host, exc)
        return result
    finally:
        client.close()


# ---------------------------------------------------------------------------
# Targets I/O (shared shape with mlpm)
# ---------------------------------------------------------------------------

def load_targets(path, default_user):
    if not os.path.isfile(path):
        raise FileNotFoundError(f"Targets file not found: {path}")
    is_json = path.endswith(".json")
    if not is_json:
        with open(path, encoding="utf-8") as f:
            head = f.read(64).lstrip()
        is_json = head[:1] in ("[", "{")
    targets = []
    if is_json:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        for entry in data:
            ip = entry.get("ip") or entry.get("host")
            if ip:
                targets.append({"host": ip, "user": entry.get("username") or default_user})
    else:
        for line in open(path, encoding="utf-8"):
            line = line.strip()
            if line and not line.startswith("#"):
                targets.append({"host": line, "user": default_user})
    if not targets:
        raise ValueError(f"No targets found in {path}")
    return targets


def aggregate_exit_code(results):
    any_ok = any(r["status"] in ("ok_added", "already_present") for r in results)
    if any(r["status"].startswith("error") for r in results):
        return EXIT_ERROR
    if any(r["status"] in ("unreachable", "auth_failed") or r["status"].startswith("connect_error")
           for r in results):
        return EXIT_WARNING if any_ok else EXIT_UNKNOWN
    return EXIT_OK


def save_output(results, path):
    if os.path.exists(path):
        bak = path + f".bak_{int(datetime.now().timestamp())}"
        os.rename(path, bak)
        log.info("Previous report backed up: %s", bak)

    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    added   = [r for r in results if r["status"] == "ok_added"]
    present = [r for r in results if r["status"] == "already_present"]
    failed  = [r for r in results if r["status"] not in ("ok_added", "already_present")]

    with open(path, "w", encoding="utf-8") as f:
        f.write(f"# sshk key-bootstrap report — generated {ts}\n")
        f.write("=" * 80 + "\n\n")
        f.write("SUMMARY\n")
        f.write(f"  Hosts processed   : {len(results)}\n")
        f.write(f"  ✓ Key added       : {len(added)}\n")
        f.write(f"  ✓ Already present : {len(present)}\n")
        f.write(f"  ✗ Problems        : {len(failed)}\n")
        f.write("\n" + "=" * 80 + "\n\n")
        for title, lst in (("KEY ADDED", added), ("ALREADY PRESENT", present), ("PROBLEMS", failed)):
            if not lst:
                continue
            f.write(f"--- {title} ({len(lst)}) ---\n")
            for r in lst:
                extra = f"  {r.get('detail','')}" if r.get("detail") else ""
                f.write(f"  {r['host']:<22} {r['status']}{extra}\n")
            f.write("\n")

    json_path = os.path.splitext(path)[0] + ".json"
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump({"generated": ts, "results": results}, f, indent=2, ensure_ascii=False)

    log.info("TXT report : %s", path)
    log.info("JSON report: %s", json_path)
    log.info("Summary    : %d added | %d present | %d problems",
             len(added), len(present), len(failed))


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        description="SSH public-key bootstrap across a host fleet.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument("targets", help="Host-list file or servers.json")
    parser.add_argument("--pubkey", default=None, help="Public key file to install")
    parser.add_argument("--gen", action="store_true", help="Generate an ed25519 key if none found")
    parser.add_argument("--user", default=getpass.getuser(), help="SSH username")
    parser.add_argument("--ask-pass", action="store_true", help="Prompt for an SSH password")
    parser.add_argument("--key", default=None, help="SSH private key file to authenticate with")
    parser.add_argument("--port", type=int, default=22, help="SSH port (default: 22)")
    parser.add_argument("--workers", type=int, default=8, help="Parallel connections (default: 8)")
    parser.add_argument("--log-file", default=None, help="Save log to file")
    parser.add_argument("--output", default="sshk_report.txt", help="Report file")
    parser.add_argument("--accept-new-hostkeys", action="store_true", default=False,
                        help="Trust SSH host keys not yet in ~/.ssh/known_hosts (first contact "
                             "only; a changed key is still refused)")
    args = parser.parse_args()

    global log, ACCEPT_NEW_HOSTKEYS
    ACCEPT_NEW_HOSTKEYS = args.accept_new_hostkeys
    log = setup_logging(args.log_file)

    try:
        pubkey_path = find_pubkey(args.pubkey, args.gen)
        with open(pubkey_path, encoding="utf-8") as f:
            pubkey_line = f.read().strip()
        if not pubkey_line:
            raise ValueError(f"Public key file is empty: {pubkey_path}")
    except (FileNotFoundError, ValueError, subprocess.CalledProcessError) as exc:
        log.error("%s", exc)
        sys.exit(EXIT_UNKNOWN)

    try:
        targets = load_targets(args.targets, args.user)
    except (FileNotFoundError, ValueError, json.JSONDecodeError) as exc:
        log.error("%s", exc)
        sys.exit(EXIT_UNKNOWN)

    password = getpass.getpass(f"SSH password for {args.user}: ") if args.ask_pass else None

    log.info("=" * 60)
    log.info("sshk — installing %s on %d host(s)", os.path.basename(pubkey_path), len(targets))
    log.info("=" * 60)

    results = []
    with ThreadPoolExecutor(max_workers=args.workers) as ex:
        futures = {
            ex.submit(install_key, t, args.port, password, args.key, pubkey_line): t
            for t in targets
        }
        for fut in as_completed(futures):
            t = futures[fut]
            try:
                results.append(fut.result())
            except Exception as exc:
                log.error("[%s] Unhandled exception: %s", t["host"], exc)
                results.append({"host": t["host"], "user": t["user"],
                                "status": f"error: {exc}", "timestamp": datetime.now().isoformat()})

    results.sort(key=lambda r: r["host"])
    save_output(results, args.output)
    code = aggregate_exit_code(results)
    log.info("Overall status: %s", {EXIT_OK: "OK", EXIT_WARNING: "WARNING",
                                    EXIT_ERROR: "ERROR", EXIT_UNKNOWN: "UNKNOWN"}[code])
    sys.exit(code)


if __name__ == "__main__":
    main()
