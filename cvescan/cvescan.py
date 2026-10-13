"""
cvescan.py — Agentless CVE / security-update scanner for Unix hosts

USAGE:
    python cvescan.py host_list.txt [--user USER] [--ask-pass] [--key KEYFILE]
                       [--workers N] [--min-severity LEVEL] [--port PORT]
                       [--log-file FILE] [--output FILE]

OPTIONS:
    host_list.txt          File with one host/IP per line (lines starting with # are ignored)
    --user USER            SSH username (default: current local user)
    --ask-pass             Prompt for an SSH password (default: use key/agent auth)
    --key KEYFILE          Path to a private key file (default: agent / ~/.ssh defaults)
    --port PORT            SSH port (default: 22)
    --workers N            Parallel SSH connections (default: 8)
    --min-severity LEVEL   Only report findings >= LEVEL: low|moderate|important|critical
                           (default: low — report everything)
    --log-file FILE        Save log to file
    --output FILE          Output report file (default: cve_report.txt; JSON written alongside)
    -h / --help            Show this help

WHAT IT DOES:
    Connects over SSH (read-only, no changes made) and asks each host's *native* package
    manager for the security updates / CVEs it already knows about. This uses vendor-curated
    data — the same source `dnf`, `zypper` and Debian's security team publish — so results
    are accurate and need no external CVE database or API key.

    Supported families (auto-detected via /etc/os-release):
      rhel / fedora / rocky / alma / centos  → dnf|yum updateinfo list cves
      suse / opensuse                        → zypper list-patches --cve
      debian / ubuntu                        → debsecan, else apt security-pocket updates

EXIT CODES (Nagios-compatible):
    0 OK        no security updates pending on any host
    1 WARNING   only low/moderate findings
    2 ERROR     at least one important/critical finding
    3 UNKNOWN   no findings, but one or more hosts could not be scanned

NOTES:
    - Strictly read-only: no `apt-get update`, no installs, no config changes.
    - The queries run fine as a non-root user on every supported distro.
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
# Exit codes (Nagios-compatible — same convention as rcmd.sh)
# ---------------------------------------------------------------------------

EXIT_OK, EXIT_WARNING, EXIT_ERROR, EXIT_UNKNOWN = 0, 1, 2, 3


# ---------------------------------------------------------------------------
# Severity model
# ---------------------------------------------------------------------------

# Canonical severity → rank. Higher is worse.
SEVERITY_RANK = {
    "critical": 4,
    "important": 3,
    "high": 3,
    "moderate": 2,
    "medium": 2,
    "low": 1,
    "unknown": 0,
}

# Vendor wording → canonical severity
_SEV_ALIASES = {
    "critical": "critical",
    "important": "important",
    "high": "important",
    "moderate": "moderate",
    "medium": "moderate",
    "low": "low",
    "none": "unknown",
    "unspecified": "unknown",
}

_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)


def normalize_severity(raw):
    if not raw:
        return "unknown"
    return _SEV_ALIASES.get(raw.strip().lower(), "unknown")


# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------

def setup_logging(log_file=None):
    logger = logging.getLogger("cvescan")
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
_CMD_TIMEOUT = 90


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
    """Run a command, return (rc, stdout, stderr). Never raises on non-zero exit."""
    stdin, stdout, stderr = client.exec_command(cmd, timeout=_CMD_TIMEOUT)
    out = stdout.read().decode("utf-8", "replace")
    err = stderr.read().decode("utf-8", "replace")
    rc = stdout.channel.recv_exit_status()
    return rc, out, err


# ---------------------------------------------------------------------------
# Distro detection
# ---------------------------------------------------------------------------

def detect_family(client):
    """Return (family, pretty_name). family ∈ {rhel, suse, debian, unknown}."""
    rc, out, _ = run_remote(client, "cat /etc/os-release 2>/dev/null")
    fields = {}
    for line in out.splitlines():
        if "=" in line:
            k, _, v = line.partition("=")
            fields[k.strip()] = v.strip().strip('"')
    ident = " ".join([
        fields.get("ID", ""), fields.get("ID_LIKE", ""),
    ]).lower()
    pretty = fields.get("PRETTY_NAME") or fields.get("NAME") or "unknown"

    if any(d in ident for d in ("rhel", "fedora", "centos", "rocky", "almalinux", "alma", "ol", "amzn")):
        return "rhel", pretty
    if any(d in ident for d in ("suse", "sles", "opensuse")):
        return "suse", pretty
    if any(d in ident for d in ("debian", "ubuntu", "mint", "raspbian")):
        return "debian", pretty
    return "unknown", pretty


# ---------------------------------------------------------------------------
# Per-family scanners. Each returns (findings, note).
# A finding is {"cve": str|None, "severity": canonical, "package": str, "advisory": str}.
# ---------------------------------------------------------------------------

def _remote_has(client, binary):
    rc, out, _ = run_remote(client, f"command -v {binary} >/dev/null 2>&1 && echo yes || echo no")
    return out.strip() == "yes"


def scan_rhel(client):
    mgr = "dnf" if _remote_has(client, "dnf") else ("yum" if _remote_has(client, "yum") else None)
    if not mgr:
        return [], "no dnf/yum found"

    # `updateinfo list cves` prints one row per (CVE, package):
    #   CVE-2024-1234 Important/Sec.  openssl-1.1.1k-9.el8.x86_64
    rc, out, err = run_remote(client, f"{mgr} -q updateinfo list cves 2>/dev/null")
    findings = []
    for line in out.splitlines():
        line = line.strip()
        m = _CVE_RE.search(line)
        if not m:
            continue
        parts = line.split()
        # severity token usually looks like "Important/Sec." in field[1]
        sev_raw = ""
        if len(parts) >= 2 and "/" in parts[1]:
            sev_raw = parts[1].split("/")[0]
        pkg = parts[-1] if parts else ""
        findings.append({
            "cve": m.group(0).upper(),
            "severity": normalize_severity(sev_raw),
            "package": pkg,
            "advisory": "",
        })
    note = "" if findings else "no pending security updates"
    return findings, note


def scan_suse(client):
    if not _remote_has(client, "zypper"):
        return [], "no zypper found"
    # `zypper lp --cve` lists security patches with their CVE references.
    rc, out, err = run_remote(client, "zypper -q --non-interactive list-patches --cve 2>/dev/null")
    findings = []
    for line in out.splitlines():
        if "CVE-" not in line.upper():
            continue
        cols = [c.strip() for c in line.split("|")]
        # Typical columns: Repository | Name | Category | Severity | Interactive | Status | Summary
        sev_raw, name = "", ""
        if len(cols) >= 4:
            name = cols[1]
            sev_raw = cols[3]
        for cve in _CVE_RE.findall(line):
            findings.append({
                "cve": cve.upper(),
                "severity": normalize_severity(sev_raw),
                "package": name,
                "advisory": "",
            })
    note = "" if findings else "no pending security patches"
    return findings, note


def scan_debian(client):
    # Preferred: debsecan maps installed packages to CVE IDs.
    if _remote_has(client, "debsecan"):
        rc, out, err = run_remote(client, "debsecan --format detail 2>/dev/null")
        findings = []
        for line in out.splitlines():
            for cve in _CVE_RE.findall(line):
                # debsecan detail lines look like: "CVE-2024-1234 (pkgname) ... urgency: high"
                sev_raw = ""
                msev = re.search(r"urgency[:\s]+(\w+)", line, re.IGNORECASE)
                if msev:
                    sev_raw = msev.group(1)
                mpkg = re.search(r"\(([^)]+)\)", line)
                findings.append({
                    "cve": cve.upper(),
                    "severity": normalize_severity(sev_raw),
                    "package": mpkg.group(1) if mpkg else "",
                    "advisory": "",
                })
        if findings:
            return findings, ""
        return [], "debsecan: no known vulnerabilities"

    # Fallback: no per-CVE tool installed. Report packages upgradable from the
    # security pocket — actionable, even without CVE IDs. (apt list is read-only.)
    rc, out, err = run_remote(
        client,
        "apt list --upgradable 2>/dev/null | grep -i security || true",
    )
    findings = []
    for line in out.splitlines():
        line = line.strip()
        if not line or "/" not in line:
            continue
        pkg = line.split("/")[0]
        findings.append({
            "cve": None,
            "severity": "important",   # security-pocket update — treat as important
            "package": pkg,
            "advisory": "debian-security",
        })
    if findings:
        note = "security-pocket updates (install 'debsecan' for CVE IDs)"
    else:
        note = "no security-pocket updates (install 'debsecan' for full CVE detail)"
    return findings, note


_SCANNERS = {
    "rhel": scan_rhel,
    "suse": scan_suse,
    "debian": scan_debian,
}


# ---------------------------------------------------------------------------
# Per-host orchestration
# ---------------------------------------------------------------------------

def scan_host(host, port, username, password, key_filename, min_rank):
    result = {
        "host": host,
        "status": "",
        "os": "",
        "family": "",
        "findings": [],
        "counts": {},
        "max_severity": "none",
        "note": "",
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
        family, pretty = detect_family(client)
        result["os"], result["family"] = pretty, family

        scanner = _SCANNERS.get(family)
        if scanner is None:
            result["status"] = "unsupported"
            result["note"] = f"unsupported distro family ({pretty})"
            log.warning("[%s] ✗ unsupported: %s", host, pretty)
            return result

        findings, note = scanner(client)
    except Exception as exc:
        result["status"] = f"scan_error: {exc}"
        log.error("[%s] ✗ scan_error: %s", host, exc)
        return result
    finally:
        client.close()

    # Apply severity floor
    findings = [f for f in findings if SEVERITY_RANK.get(f["severity"], 0) >= min_rank]

    result["findings"] = findings
    result["note"] = note
    result["status"] = "ok"

    counts = {}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    result["counts"] = counts

    if findings:
        worst = max(SEVERITY_RANK.get(f["severity"], 0) for f in findings)
        result["max_severity"] = next(k for k, v in SEVERITY_RANK.items() if v == worst)
        n_cve = len({f["cve"] for f in findings if f["cve"]})
        log.info("[%s] ⚠ %s — %d findings (%d CVEs), max=%s",
                 host, pretty, len(findings), n_cve, result["max_severity"])
    else:
        log.info("[%s] ✓ %s — clean (%s)", host, pretty, note or "no findings")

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


def aggregate_exit_code(results):
    """Nagios-style overall status across the whole fleet."""
    worst_rank = 0
    any_scanned_ok = False
    any_problem = False
    for r in results:
        if r["status"] == "ok":
            any_scanned_ok = True
            for f in r["findings"]:
                worst_rank = max(worst_rank, SEVERITY_RANK.get(f["severity"], 0))
        elif r["status"] in ("unreachable", "auth_failed", "unsupported") or \
                r["status"].startswith(("connect_error", "scan_error")):
            any_problem = True

    if worst_rank >= 3:
        return EXIT_ERROR
    if worst_rank >= 1:
        return EXIT_WARNING
    if any_problem and not any_scanned_ok:
        return EXIT_UNKNOWN
    if any_problem:
        return EXIT_WARNING
    return EXIT_OK


def save_output(results, path):
    if os.path.exists(path):
        bak = path + f".bak_{int(datetime.now().timestamp())}"
        os.rename(path, bak)
        log.info("Previous report backed up: %s", bak)

    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    vuln   = [r for r in results if r["status"] == "ok" and r["findings"]]
    clean  = [r for r in results if r["status"] == "ok" and not r["findings"]]
    failed = [r for r in results if r["status"] != "ok"]

    # Fleet-wide severity tally
    fleet_counts = {}
    total_cves = set()
    for r in vuln:
        for f in r["findings"]:
            fleet_counts[f["severity"]] = fleet_counts.get(f["severity"], 0) + 1
            if f["cve"]:
                total_cves.add(f["cve"])

    def sev_line():
        order = ["critical", "important", "moderate", "low", "unknown"]
        return " | ".join(f"{s}: {fleet_counts.get(s, 0)}" for s in order)

    with open(path, "w", encoding="utf-8") as f:
        f.write(f"# CVE scan report — generated {ts}\n")
        f.write("=" * 80 + "\n\n")
        f.write("SUMMARY\n")
        f.write(f"  Hosts scanned      : {len(results)}\n")
        f.write(f"  ⚠ With findings    : {len(vuln)}\n")
        f.write(f"  ✓ Clean            : {len(clean)}\n")
        f.write(f"  ✗ Not scanned      : {len(failed)}\n")
        f.write(f"  Unique CVEs        : {len(total_cves)}\n")
        f.write(f"  Severity tally     : {sev_line()}\n")
        f.write("\n" + "=" * 80 + "\n\n")

        if vuln:
            f.write(f"--- HOSTS WITH FINDINGS ({len(vuln)}) ---\n\n")
            # worst first
            vuln.sort(key=lambda r: -SEVERITY_RANK.get(r["max_severity"], 0))
            for r in vuln:
                f.write(f"● {r['host']}  [{r['os']}]  max={r['max_severity']}  "
                        f"({len(r['findings'])} findings)\n")
                # sort findings worst-first
                for fd in sorted(r["findings"],
                                 key=lambda x: -SEVERITY_RANK.get(x["severity"], 0)):
                    cve = fd["cve"] or "(no-cve)"
                    f.write(f"    {fd['severity']:<10} {cve:<18} {fd['package']}\n")
                f.write("\n")

        if clean:
            f.write(f"--- CLEAN ({len(clean)}) ---\n")
            for r in clean:
                f.write(f"  {r['host']:<22} {r['os']}  ({r['note']})\n")
            f.write("\n")

        if failed:
            f.write(f"--- NOT SCANNED ({len(failed)}) ---\n")
            for r in failed:
                f.write(f"  {r['host']:<22} {r['status']}\n")
            f.write("\n")

    json_path = os.path.splitext(path)[0] + ".json"
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump({
            "generated": ts,
            "hosts_scanned": len(results),
            "unique_cves": len(total_cves),
            "severity_tally": fleet_counts,
            "results": results,
        }, f, indent=2, ensure_ascii=False)

    log.info("TXT report : %s", path)
    log.info("JSON report: %s", json_path)
    log.info("Summary    : %d with findings | %d clean | %d not scanned | %d unique CVEs",
             len(vuln), len(clean), len(failed), len(total_cves))


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        description="Agentless CVE / security-update scanner for Unix hosts.",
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
                        default="low", help="Report findings >= this level (default: low)")
    parser.add_argument("--log-file", default=None, help="Save log to file")
    parser.add_argument("--output", default="cve_report.txt",
                        help="Output report file (default: cve_report.txt)")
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
    log.info("CVE scan — %d host(s), user=%s, workers=%d, min-severity=%s",
             len(hosts), args.user, args.workers, args.min_severity)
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
                    "host": h, "status": f"exception: {exc}", "findings": [],
                    "os": "", "family": "", "counts": {}, "max_severity": "none",
                    "note": "", "timestamp": datetime.now().isoformat(),
                })

    results.sort(key=lambda r: r["host"])
    save_output(results, args.output)

    code = aggregate_exit_code(results)
    log.info("Overall status: %s", {EXIT_OK: "OK", EXIT_WARNING: "WARNING",
                                    EXIT_ERROR: "ERROR", EXIT_UNKNOWN: "UNKNOWN"}[code])
    sys.exit(code)


if __name__ == "__main__":
    main()
