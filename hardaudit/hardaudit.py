"""
hardaudit.py — Agentless security-hardening / compliance scanner for Unix hosts

USAGE:
    python hardaudit.py host_list.txt [--user USER] [--ask-pass] [--key KEYFILE]
                        [--workers N] [--min-severity LEVEL] [--port PORT]
                        [--fail-under SCORE] [--log-file FILE] [--output FILE]

OPTIONS:
    host_list.txt          File with one host/IP per line (lines starting with # are ignored)
    --user USER            SSH username (default: current local user)
    --ask-pass             Prompt for an SSH password (default: use key/agent auth)
    --key KEYFILE          Path to a private key file (default: agent / ~/.ssh defaults)
    --port PORT            SSH port (default: 22)
    --workers N            Parallel SSH connections (default: 8)
    --min-severity LEVEL   Only report failed checks >= LEVEL: low|moderate|important|critical
                           (default: low — report everything)
    --fail-under SCORE     Treat a host as failing (WARNING) if its score < SCORE (default: off)
    --log-file FILE        Save log to file
    --output FILE          Output report file (default: hardening_report.txt; JSON alongside)
    -h / --help            Show this help

WHAT IT DOES:
    Connects over SSH (read-only, no changes made) and evaluates each host against a
    baseline of CIS-style hardening checks: SSH daemon configuration, sensitive-file
    permissions, privileged accounts, firewall state, insecure listening services, and
    a few kernel/policy settings. Each host gets a 0–100 hardening score (severity-weighted)
    and a per-check pass/fail breakdown.

    It is the configuration-posture sibling of cvescan: cvescan asks "do I have vulnerable
    packages?", hardaudit asks "is the box configured securely?".

EXIT CODES (Nagios-compatible):
    0 OK        every check passed on every host
    1 WARNING   only low/moderate checks failed (or some hosts below --fail-under)
    2 ERROR     at least one important/critical check failed
    3 UNKNOWN   nothing evaluated, but one or more hosts could not be scanned

NOTES:
    - Strictly read-only: only inspects config/state, never changes anything.
    - Runs as a non-root user; checks that genuinely need root (e.g. reading /etc/shadow
      contents) are reported as 'unknown' rather than guessed.
"""

import sys
import os
import re
import json
import getpass
import logging
import argparse
import socket
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed

import paramiko


# ---------------------------------------------------------------------------
# Exit codes (Nagios-compatible — same convention as rcmd.sh / cvescan.py)
# ---------------------------------------------------------------------------

EXIT_OK, EXIT_WARNING, EXIT_ERROR, EXIT_UNKNOWN = 0, 1, 2, 3


# ---------------------------------------------------------------------------
# Severity model (shared with cvescan.py)
# ---------------------------------------------------------------------------

SEVERITY_RANK = {"critical": 4, "important": 3, "moderate": 2, "low": 1, "unknown": 0}


# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------

def setup_logging(log_file=None):
    logger = logging.getLogger("hardaudit")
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
# SSH helpers
# ---------------------------------------------------------------------------

_TCP_TIMEOUT = 5
_SSH_TIMEOUT = 12

# Host-key policy. By default the server key must already be in
# ~/.ssh/known_hosts (like ssh StrictHostKeyChecking=yes). --accept-new-hostkeys
# trusts keys seen for the first time (OpenSSH "accept-new"); a key that
# CHANGED is refused either way. AutoAddPolicy without known_hosts used to
# accept any key, i.e. any man-in-the-middle.
ACCEPT_NEW_HOSTKEYS = False
_CMD_TIMEOUT = 30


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


def make_runner(client):
    """Return a run(cmd) -> (rc, stdout, stderr) bound to this client."""
    def run(cmd):
        stdin, stdout, stderr = client.exec_command(cmd, timeout=_CMD_TIMEOUT)
        out = stdout.read().decode("utf-8", "replace")
        err = stderr.read().decode("utf-8", "replace")
        rc = stdout.channel.recv_exit_status()
        return rc, out, err
    return run


# ---------------------------------------------------------------------------
# Host context (shared facts gathered once per host)
# ---------------------------------------------------------------------------

def build_context(run):
    ctx = {"is_root": False, "sshd": {}}

    rc, out, _ = run("id -u 2>/dev/null")
    ctx["is_root"] = out.strip() == "0"

    # Effective sshd config when we can (root); otherwise parse the config file.
    rc, out, _ = run("sshd -T 2>/dev/null")
    cfg = {}
    if out.strip():
        for line in out.splitlines():
            key, _, val = line.partition(" ")
            if key:
                cfg[key.strip().lower()] = val.strip().lower()
    else:
        rc, out, _ = run("cat /etc/ssh/sshd_config 2>/dev/null")
        for line in out.splitlines():
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            parts = s.split(None, 1)
            if len(parts) == 2:
                cfg[parts[0].lower()] = parts[1].strip().lower()  # last directive wins
    ctx["sshd"] = cfg
    return ctx


# ---------------------------------------------------------------------------
# Check helpers
# ---------------------------------------------------------------------------

def _mode_octal(out):
    """Parse 'stat -c %a' style output into an int, or None."""
    tok = out.strip().split()
    if not tok:
        return None
    try:
        return int(tok[0], 8)
    except ValueError:
        return None


# Each check: fn(run, ctx) -> (status, detail)
#   status ∈ {"pass", "fail", "unknown"}

def chk_ssh_root_login(run, ctx):
    v = ctx["sshd"].get("permitrootlogin")
    if v is None:
        return "unknown", "PermitRootLogin not found"
    ok = v in ("no", "prohibit-password", "without-password", "forced-commands-only")
    return ("pass" if ok else "fail"), f"PermitRootLogin {v}"


def chk_ssh_password_auth(run, ctx):
    v = ctx["sshd"].get("passwordauthentication")
    if v is None:
        return "unknown", "PasswordAuthentication not found"
    return ("pass" if v == "no" else "fail"), f"PasswordAuthentication {v}"


def chk_ssh_empty_passwords(run, ctx):
    v = ctx["sshd"].get("permitemptypasswords")
    if v is None:
        return "unknown", "PermitEmptyPasswords not found"
    return ("pass" if v == "no" else "fail"), f"PermitEmptyPasswords {v}"


def chk_ssh_max_auth_tries(run, ctx):
    v = ctx["sshd"].get("maxauthtries")
    if v is None:
        return "unknown", "MaxAuthTries not found"
    try:
        n = int(v)
    except ValueError:
        return "unknown", f"MaxAuthTries {v}"
    return ("pass" if n <= 4 else "fail"), f"MaxAuthTries {n} (want <= 4)"


def chk_ssh_x11(run, ctx):
    v = ctx["sshd"].get("x11forwarding")
    if v is None:
        return "unknown", "X11Forwarding not found"
    return ("pass" if v == "no" else "fail"), f"X11Forwarding {v}"


def chk_shadow_perms(run, ctx):
    rc, out, _ = run("stat -c '%a %U' /etc/shadow 2>/dev/null")
    if rc != 0 or not out.strip():
        return "unknown", "cannot stat /etc/shadow"
    mode = _mode_octal(out)
    owner = out.strip().split()[1] if len(out.strip().split()) > 1 else "?"
    if mode is None:
        return "unknown", out.strip()
    # No write for group, no access at all for others.
    bad = (mode & 0o020) or (mode & 0o007)
    return ("fail" if bad else "pass"), f"/etc/shadow mode {mode:o} owner {owner}"


def chk_passwd_perms(run, ctx):
    rc, out, _ = run("stat -c '%a' /etc/passwd 2>/dev/null")
    if rc != 0 or not out.strip():
        return "unknown", "cannot stat /etc/passwd"
    mode = _mode_octal(out)
    if mode is None:
        return "unknown", out.strip()
    bad = mode & 0o022  # group/other writable
    return ("fail" if bad else "pass"), f"/etc/passwd mode {mode:o} (want 644)"


def chk_uid0_unique(run, ctx):
    rc, out, _ = run("awk -F: '($3==0){print $1}' /etc/passwd 2>/dev/null")
    names = out.split()
    if not names:
        return "unknown", "cannot read /etc/passwd"
    if names == ["root"]:
        return "pass", "only root has UID 0"
    return "fail", "UID 0 accounts: " + ", ".join(names)


def chk_empty_password_accounts(run, ctx):
    if not ctx["is_root"]:
        return "unknown", "requires root to read /etc/shadow"
    rc, out, _ = run("awk -F: '($2==\"\"){print $1}' /etc/shadow 2>/dev/null")
    if rc != 0:
        return "unknown", "cannot read /etc/shadow"
    if out.strip():
        return "fail", "accounts with empty password: " + ", ".join(out.split())
    return "pass", "no accounts with empty password"


def chk_firewall(run, ctx):
    cmd = (
        "sh -c '"
        "ufw status 2>/dev/null | grep -qi \"Status: active\" && echo ufw && exit 0; "
        "systemctl is-active firewalld 2>/dev/null | grep -q \"^active\" && echo firewalld && exit 0; "
        "nft list ruleset 2>/dev/null | grep -q . && echo nftables && exit 0; "
        "iptables -S 2>/dev/null | grep -qE \"^-A\" && echo iptables && exit 0; "
        "echo none'"
    )
    rc, out, _ = run(cmd)
    val = out.strip()
    if val and val != "none":
        return "pass", f"firewall active ({val})"
    return "fail", "no active firewall detected (note: detection may need root)"


def chk_insecure_services(run, ctx):
    rc, out, _ = run("ss -tuln 2>/dev/null || netstat -tuln 2>/dev/null")
    if not out.strip():
        return "unknown", "cannot list listening sockets"
    risky = {"21": "ftp", "23": "telnet", "512": "exec", "513": "login", "514": "shell"}
    found = []
    for line in out.splitlines():
        m = re.search(r"[:.](\d+)\s", line)
        if m and m.group(1) in risky and risky[m.group(1)] not in found:
            found.append(risky[m.group(1)])
    if found:
        return "fail", "insecure services listening: " + ", ".join(found)
    return "pass", "no telnet/ftp/r-services listening"


def chk_aslr(run, ctx):
    rc, out, _ = run("sysctl -n kernel.randomize_va_space 2>/dev/null "
                     "|| cat /proc/sys/kernel/randomize_va_space 2>/dev/null")
    v = out.strip()
    if not v:
        return "unknown", "ASLR setting not readable"
    return ("pass" if v == "2" else "fail"), f"kernel.randomize_va_space = {v} (want 2)"


def chk_pass_max_days(run, ctx):
    rc, out, _ = run("grep -E '^[[:space:]]*PASS_MAX_DAYS' /etc/login.defs 2>/dev/null "
                     "| awk '{print $2}' | tail -1")
    v = out.strip()
    if not v:
        return "unknown", "PASS_MAX_DAYS not set in /etc/login.defs"
    try:
        n = int(v)
    except ValueError:
        return "unknown", f"PASS_MAX_DAYS {v}"
    return ("pass" if n <= 365 else "fail"), f"PASS_MAX_DAYS {n} (want <= 365)"


def chk_umask(run, ctx):
    rc, out, _ = run("grep -E '^[[:space:]]*UMASK' /etc/login.defs 2>/dev/null "
                     "| awk '{print $2}' | tail -1")
    v = out.strip().lower()
    if not v:
        return "unknown", "UMASK not set in /etc/login.defs"
    return ("pass" if v in ("027", "0027", "077", "0077") else "fail"), f"UMASK {v} (want 027/077)"


def chk_crontab_perms(run, ctx):
    rc, out, _ = run("stat -c '%a' /etc/crontab 2>/dev/null")
    if rc != 0 or not out.strip():
        return "unknown", "/etc/crontab not present"
    mode = _mode_octal(out)
    if mode is None:
        return "unknown", out.strip()
    bad = mode & 0o077  # any group/other access
    return ("fail" if bad else "pass"), f"/etc/crontab mode {mode:o} (want 600)"


# id, title, severity, reference, fn
CHECKS = [
    ("ssh_root_login",      "SSH root login disabled",          "important", "CIS 5.2.x", chk_ssh_root_login),
    ("ssh_password_auth",   "SSH password auth disabled",       "moderate",  "CIS 5.2.x", chk_ssh_password_auth),
    ("ssh_empty_passwords", "SSH empty passwords disabled",     "critical",  "CIS 5.2.x", chk_ssh_empty_passwords),
    ("ssh_max_auth_tries",  "SSH MaxAuthTries <= 4",            "low",       "CIS 5.2.x", chk_ssh_max_auth_tries),
    ("ssh_x11",             "SSH X11Forwarding disabled",       "low",       "CIS 5.2.x", chk_ssh_x11),
    ("shadow_perms",        "/etc/shadow permissions",          "important", "CIS 6.1.x", chk_shadow_perms),
    ("passwd_perms",        "/etc/passwd permissions",          "moderate",  "CIS 6.1.x", chk_passwd_perms),
    ("uid0_unique",         "Only root has UID 0",              "important", "CIS 6.2.x", chk_uid0_unique),
    ("empty_passwords",     "No accounts with empty password",  "critical",  "CIS 6.2.x", chk_empty_password_accounts),
    ("firewall",            "Host firewall active",             "moderate",  "CIS 3.5.x", chk_firewall),
    ("insecure_services",   "No telnet/ftp/r-services",         "important", "CIS 2.x",   chk_insecure_services),
    ("aslr",                "ASLR enabled (randomize_va_space)", "moderate", "CIS 1.5.x", chk_aslr),
    ("pass_max_days",       "Password max age <= 365 days",     "low",       "CIS 5.4.x", chk_pass_max_days),
    ("umask",               "Default UMASK 027/077",            "low",       "CIS 5.4.x", chk_umask),
    ("crontab_perms",       "/etc/crontab permissions",         "low",       "CIS 5.1.x", chk_crontab_perms),
]


# ---------------------------------------------------------------------------
# Per-host orchestration
# ---------------------------------------------------------------------------

def score_host(checks):
    """Severity-weighted 0–100 score over evaluated (pass/fail) checks."""
    earned = possible = 0
    for c in checks:
        if c["status"] not in ("pass", "fail"):
            continue
        w = SEVERITY_RANK.get(c["severity"], 1) or 1
        possible += w
        if c["status"] == "pass":
            earned += w
    if possible == 0:
        return None
    return round(100 * earned / possible)


def scan_host(host, port, username, password, key_filename, min_rank):
    result = {
        "host": host,
        "status": "",
        "score": None,
        "checks": [],
        "passed": 0, "failed": 0, "unknown": 0,
        "max_fail_severity": "none",
        "timestamp": datetime.now().isoformat(),
    }

    if not host_reachable(host, port):
        result["status"] = "unreachable"
        log.warning("[%s] ✗ unreachable (tcp/%d)", host, port)
        return result

    try:
        client = ssh_connect(host, port, username, password, key_filename)
    except paramiko.AuthenticationException:
        result["status"] = "auth_failed"
        log.warning("[%s] ✗ auth_failed", host)
        return result
    except Exception as exc:
        result["status"] = f"connect_error: {exc}"
        log.error("[%s] ✗ connect_error: %s", host, exc)
        return result

    try:
        run = make_runner(client)
        ctx = build_context(run)
        checks = []
        for cid, title, sev, ref, fn in CHECKS:
            try:
                status, detail = fn(run, ctx)
            except Exception as exc:
                status, detail = "unknown", f"check error: {exc}"
            checks.append({
                "id": cid, "title": title, "severity": sev,
                "reference": ref, "status": status, "detail": detail,
            })
    except Exception as exc:
        result["status"] = f"scan_error: {exc}"
        log.error("[%s] ✗ scan_error: %s", host, exc)
        return result
    finally:
        client.close()

    # Apply severity floor to *failed* checks for reporting (keep passes for scoring).
    visible = [c for c in checks
               if c["status"] != "fail" or SEVERITY_RANK.get(c["severity"], 0) >= min_rank]

    result["checks"] = visible
    result["score"] = score_host(checks)
    result["passed"] = sum(1 for c in checks if c["status"] == "pass")
    result["failed"] = sum(1 for c in checks if c["status"] == "fail")
    result["unknown"] = sum(1 for c in checks if c["status"] == "unknown")
    result["status"] = "ok"

    fails = [c for c in checks if c["status"] == "fail"]
    if fails:
        worst = max(SEVERITY_RANK.get(c["severity"], 0) for c in fails)
        result["max_fail_severity"] = next(k for k, v in SEVERITY_RANK.items() if v == worst)
        log.info("[%s] ⚠ score %s/100 — %d failed (max=%s), %d unknown",
                 host, result["score"], result["failed"],
                 result["max_fail_severity"], result["unknown"])
    else:
        log.info("[%s] ✓ score %s/100 — all checks passed (%d unknown)",
                 host, result["score"], result["unknown"])

    return result


# ---------------------------------------------------------------------------
# I/O
# ---------------------------------------------------------------------------

def load_hosts(path):
    if not os.path.isfile(path):
        raise FileNotFoundError(f"Host list file not found: {path}")
    hosts = [l.strip() for l in open(path, encoding="utf-8")
             if l.strip() and not l.lstrip().startswith("#")]
    if not hosts:
        raise ValueError(f"No hosts found in {path}")
    return hosts


def aggregate_exit_code(results, fail_under):
    worst_rank = 0
    any_ok = False
    any_problem = False
    below_threshold = False
    for r in results:
        if r["status"] == "ok":
            any_ok = True
            for c in r["checks"]:
                if c["status"] == "fail":
                    worst_rank = max(worst_rank, SEVERITY_RANK.get(c["severity"], 0))
            if fail_under is not None and r["score"] is not None and r["score"] < fail_under:
                below_threshold = True
        else:
            any_problem = True

    if worst_rank >= 3:
        return EXIT_ERROR
    if worst_rank >= 1 or below_threshold:
        return EXIT_WARNING
    if any_problem and not any_ok:
        return EXIT_UNKNOWN
    if any_problem:
        return EXIT_WARNING
    return EXIT_OK


def save_output(results, path, fail_under):
    if os.path.exists(path):
        bak = path + f".bak_{int(datetime.now().timestamp())}"
        os.rename(path, bak)
        log.info("Previous report backed up: %s", bak)

    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    scanned = [r for r in results if r["status"] == "ok"]
    failed_hosts = [r for r in results if r["status"] != "ok"]
    scanned.sort(key=lambda r: (r["score"] if r["score"] is not None else 999))

    scores = [r["score"] for r in scanned if r["score"] is not None]
    avg = round(sum(scores) / len(scores)) if scores else None

    with open(path, "w", encoding="utf-8") as f:
        f.write(f"# Hardening audit report — generated {ts}\n")
        f.write("=" * 80 + "\n\n")
        f.write("SUMMARY\n")
        f.write(f"  Hosts scanned      : {len(scanned)}\n")
        f.write(f"  ✗ Not scanned      : {len(failed_hosts)}\n")
        f.write(f"  Average score      : {avg if avg is not None else 'n/a'}/100\n")
        if fail_under is not None:
            below = [r for r in scanned if r["score"] is not None and r["score"] < fail_under]
            f.write(f"  Below --fail-under : {len(below)} (threshold {fail_under})\n")
        f.write("\n" + "=" * 80 + "\n\n")

        if scanned:
            f.write(f"--- HOST RESULTS (worst score first, {len(scanned)}) ---\n\n")
            for r in scanned:
                f.write(f"● {r['host']}  score {r['score']}/100  "
                        f"(pass {r['passed']} / fail {r['failed']} / unknown {r['unknown']})\n")
                fails = [c for c in r["checks"] if c["status"] == "fail"]
                for c in sorted(fails, key=lambda x: -SEVERITY_RANK.get(x["severity"], 0)):
                    f.write(f"    FAIL  {c['severity']:<10} {c['title']:<34} {c['detail']}\n")
                unknowns = [c for c in r["checks"] if c["status"] == "unknown"]
                for c in unknowns:
                    f.write(f"    ----  {'unknown':<10} {c['title']:<34} {c['detail']}\n")
                f.write("\n")

        if failed_hosts:
            f.write(f"--- NOT SCANNED ({len(failed_hosts)}) ---\n")
            for r in failed_hosts:
                f.write(f"  {r['host']:<22} {r['status']}\n")
            f.write("\n")

    json_path = os.path.splitext(path)[0] + ".json"
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump({
            "generated": ts,
            "hosts_scanned": len(scanned),
            "average_score": avg,
            "results": results,
        }, f, indent=2, ensure_ascii=False)

    log.info("TXT report : %s", path)
    log.info("JSON report: %s", json_path)
    log.info("Summary    : %d scanned | %d not scanned | avg score %s",
             len(scanned), len(failed_hosts), avg)


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        description="Agentless security-hardening / compliance scanner for Unix hosts.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument("host_list", help="File with one host/IP per line")
    parser.add_argument("--user", default=getpass.getuser(), help="SSH username (default: current user)")
    parser.add_argument("--ask-pass", action="store_true", help="Prompt for an SSH password")
    parser.add_argument("--key", default=None, help="Private key file")
    parser.add_argument("--port", type=int, default=22, help="SSH port (default: 22)")
    parser.add_argument("--workers", type=int, default=8, help="Parallel connections (default: 8)")
    parser.add_argument("--min-severity", choices=["low", "moderate", "important", "critical"],
                        default="low", help="Report failed checks >= this level (default: low)")
    parser.add_argument("--fail-under", type=int, default=None,
                        help="Flag hosts scoring below this value (0-100)")
    parser.add_argument("--log-file", default=None, help="Save log to file")
    parser.add_argument("--output", default="hardening_report.txt",
                        help="Output report file (default: hardening_report.txt)")
    parser.add_argument("--accept-new-hostkeys", action="store_true", default=False,
                        help="Trust SSH host keys not yet in ~/.ssh/known_hosts (first contact "
                             "only; a changed key is still refused)")
    args = parser.parse_args()

    global log, ACCEPT_NEW_HOSTKEYS
    ACCEPT_NEW_HOSTKEYS = args.accept_new_hostkeys
    log = setup_logging(args.log_file)

    try:
        hosts = load_hosts(args.host_list)
    except (FileNotFoundError, ValueError) as exc:
        log.error("%s", exc)
        sys.exit(EXIT_UNKNOWN)

    password = getpass.getpass(f"SSH password for {args.user}: ") if args.ask_pass else None
    min_rank = SEVERITY_RANK[args.min_severity]

    log.info("=" * 60)
    log.info("Hardening audit — %d host(s), user=%s, workers=%d, %d checks",
             len(hosts), args.user, args.workers, len(CHECKS))
    log.info("Read-only: no changes are made to any host.")
    log.info("=" * 60)

    results = []
    with ThreadPoolExecutor(max_workers=args.workers) as executor:
        futures = {
            executor.submit(scan_host, h, args.port, args.user, password, args.key, min_rank): h
            for h in hosts
        }
        for future in as_completed(futures):
            h = futures[future]
            try:
                results.append(future.result())
            except Exception as exc:
                log.error("[%s] Unhandled exception: %s", h, exc)
                results.append({
                    "host": h, "status": f"exception: {exc}", "score": None,
                    "checks": [], "passed": 0, "failed": 0, "unknown": 0,
                    "max_fail_severity": "none", "timestamp": datetime.now().isoformat(),
                })

    results.sort(key=lambda r: r["host"])
    save_output(results, args.output, args.fail_under)

    code = aggregate_exit_code(results, args.fail_under)
    log.info("Overall status: %s", {EXIT_OK: "OK", EXIT_WARNING: "WARNING",
                                    EXIT_ERROR: "ERROR", EXIT_UNKNOWN: "UNKNOWN"}[code])
    sys.exit(code)


if __name__ == "__main__":
    main()
