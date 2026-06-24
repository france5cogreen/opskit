"""
upgrader.py — mlpm: cross-distro package upgrader across a host fleet

USAGE:
    python3 upgrader.py <targets> [--wet-run] [--deb PATH] [auth/options]
    python3 upgrader.py <targets> --gui      # open the Server Manager GUI
    python3 upgrader.py --gui                # GUI only (edit servers.json)

TARGETS:
    A host-list file (one host/IP per line, '#' comments ignored) OR a servers.json
    file (a JSON list of {"ip", "username", "description"}). With servers.json the
    per-host username overrides --user.

WHAT IT DOES (CLI, the default):
    SSH into each host, detect the distribution via /etc/os-release, and upgrade
    packages with the native manager (apt / dnf|yum / zypper / pacman / apk).
    Dry-run by default — it only lists what *would* be upgraded. Pass --wet-run to
    actually apply. With --deb it instead uploads and installs local .deb files
    (Debian/Ubuntu hosts only).

OPTIONS:
    <targets>            Host-list file or servers.json
    --wet-run            Apply upgrades for real (default: dry-run / simulation)
    --deb PATH           A .deb file or a directory of .deb files to install
    --user USER          SSH username (default: current user; overridden by servers.json)
    --ask-pass           Prompt for an SSH password (default: key/agent auth)
    --key KEYFILE        SSH private key file
    --port PORT          SSH port (default: 22)
    --workers N          Parallel SSH connections (default: 8)
    --ask-become-pass    Prompt for a sudo password (for non-root SSH users)
    --gui                Open the Server Manager GUI instead of running the CLI
    --log-file FILE      Save log to file
    --output FILE        Report file (default: upgrade_report.txt; JSON alongside)
    -h / --help          Show this help

EXIT CODES (Nagios-compatible):
    0 OK        nothing to upgrade / all upgrades applied cleanly
    1 WARNING   updates pending (dry-run) or non-fatal issues
    2 ERROR     an upgrade failed on at least one host
    3 UNKNOWN   nothing evaluated, but one or more hosts could not be reached

NOTES:
    - Dry-run does not modify hosts and does not refresh package indexes.
    - --wet-run needs root: the SSH user must be root or have (ideally passwordless)
      sudo. Use --ask-become-pass to supply a sudo password.
"""

import sys
import os
import re
import json
import glob
import getpass
import logging
import argparse
import socket
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed

# paramiko is only needed for the CLI; the GUI also uses it for reachability.
try:
    import paramiko
except ImportError:
    paramiko = None


# ---------------------------------------------------------------------------
# Exit codes (Nagios-compatible — shared convention across the suite)
# ---------------------------------------------------------------------------

EXIT_OK, EXIT_WARNING, EXIT_ERROR, EXIT_UNKNOWN = 0, 1, 2, 3

DEFAULT_CONFIG = "servers.json"


# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------

def setup_logging(log_file=None):
    logger = logging.getLogger("mlpm")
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
# SSH helpers (paramiko) — consistent with cvescan / hardaudit
# ---------------------------------------------------------------------------

_TCP_TIMEOUT = 5
_SSH_TIMEOUT = 12
_CMD_TIMEOUT = 600   # upgrades can be slow


def host_reachable(host, port):
    try:
        with socket.create_connection((host, port), timeout=_TCP_TIMEOUT):
            return True
    except OSError:
        return False


def ssh_connect(host, port, username, password, key_filename):
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    client.connect(
        hostname=host, port=port, username=username,
        password=password, key_filename=key_filename,
        look_for_keys=(password is None), allow_agent=(password is None),
        timeout=_SSH_TIMEOUT, banner_timeout=_SSH_TIMEOUT, auth_timeout=_SSH_TIMEOUT,
    )
    return client


def make_runner(client, become_pass=None):
    """Return run(cmd, sudo=False) -> (rc, stdout, stderr)."""
    def run(cmd, sudo=False):
        real = cmd
        if sudo:
            if become_pass is not None:
                # Read the sudo password from stdin once, then run.
                real = f"sudo -S -p '' sh -c {_shquote(cmd)}"
            else:
                real = f"sudo -n sh -c {_shquote(cmd)}"
        stdin, stdout, stderr = client.exec_command(real, timeout=_CMD_TIMEOUT)
        if sudo and become_pass is not None:
            try:
                stdin.write(become_pass + "\n")
                stdin.flush()
            except OSError:
                pass
        out = stdout.read().decode("utf-8", "replace")
        err = stderr.read().decode("utf-8", "replace")
        rc = stdout.channel.recv_exit_status()
        return rc, out, err
    return run


def _shquote(s):
    return "'" + s.replace("'", "'\\''") + "'"


# ---------------------------------------------------------------------------
# Distro detection + upgrade plans
# ---------------------------------------------------------------------------

def detect_family(run):
    rc, out, _ = run("cat /etc/os-release 2>/dev/null")
    fields = {}
    for line in out.splitlines():
        if "=" in line:
            k, _, v = line.partition("=")
            fields[k.strip()] = v.strip().strip('"')
    ident = (fields.get("ID", "") + " " + fields.get("ID_LIKE", "")).lower()
    pretty = fields.get("PRETTY_NAME") or fields.get("NAME") or "unknown"
    if any(d in ident for d in ("debian", "ubuntu", "mint", "raspbian")):
        return "debian", pretty
    if any(d in ident for d in ("rhel", "fedora", "centos", "rocky", "almalinux", "alma", "ol", "amzn")):
        return "rhel", pretty
    if any(d in ident for d in ("suse", "sles", "opensuse")):
        return "suse", pretty
    if "arch" in ident or "manjaro" in ident:
        return "arch", pretty
    if "alpine" in ident:
        return "alpine", pretty
    return "unknown", pretty


# Per-family: command to *list* pending upgrades (dry) and to *apply* them (wet).
_PLANS = {
    "debian": {
        "list": "apt list --upgradable 2>/dev/null | grep -v '^Listing'",
        "apply": "apt-get update && DEBIAN_FRONTEND=noninteractive apt-get -y upgrade",
        "pm": "apt",
    },
    "rhel": {
        "list": "dnf -q check-update 2>/dev/null || yum -q check-update 2>/dev/null",
        "apply": "(command -v dnf >/dev/null && dnf -y upgrade) || yum -y update",
        "pm": "dnf/yum",
    },
    "suse": {
        "list": "zypper -q -n list-updates 2>/dev/null",
        "apply": "zypper -n refresh && zypper -n up",
        "pm": "zypper",
    },
    "arch": {
        "list": "pacman -Qu 2>/dev/null",
        "apply": "pacman -Syu --noconfirm",
        "pm": "pacman",
    },
    "alpine": {
        "list": "apk -u list 2>/dev/null",
        "apply": "apk update && apk upgrade",
        "pm": "apk",
    },
}


def _count_lines(text):
    return len([l for l in text.splitlines() if l.strip()])


# ---------------------------------------------------------------------------
# .deb upload + install (Debian-family only)
# ---------------------------------------------------------------------------

def collect_debs(path):
    if os.path.isdir(path):
        return sorted(glob.glob(os.path.join(path, "*.deb")))
    if os.path.isfile(path) and path.endswith(".deb"):
        return [path]
    return []


def install_debs(client, run, deb_files, wet):
    names = [os.path.basename(f) for f in deb_files]
    if not wet:
        return "ok_dry_run", f"would install {len(names)} .deb: " + ", ".join(names)

    remote_dir = "/tmp/mlpm_debs"
    run(f"mkdir -p {remote_dir}")
    sftp = client.open_sftp()
    try:
        for f in deb_files:
            sftp.put(f, f"{remote_dir}/{os.path.basename(f)}")
    finally:
        sftp.close()

    rc, out, err = run(f"dpkg -i {remote_dir}/*.deb; apt-get -f -y install", sudo=True)
    run(f"rm -rf {remote_dir}")
    if rc == 0:
        return "ok_upgraded", f"installed {len(names)} .deb"
    return "error", (err or out).strip()[:300]


# ---------------------------------------------------------------------------
# Per-host orchestration
# ---------------------------------------------------------------------------

def process_host(target, port, password, key_filename, become_pass, wet, deb_files):
    host = target["host"]
    user = target["user"]
    result = {
        "host": host, "user": user, "status": "", "distro": "",
        "action": "", "updates": None, "detail": "",
        "timestamp": datetime.now().isoformat(),
    }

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
        run = make_runner(client, become_pass)
        rc, idout, _ = run("id -u 2>/dev/null")
        is_root = idout.strip() == "0"
        sudo = not is_root
        family, pretty = detect_family(run)
        result["distro"] = pretty

        if deb_files is not None:
            if family != "debian":
                result["status"] = "skipped"
                result["detail"] = f".deb install only supported on Debian-family ({pretty})"
                log.warning("[%s] ✗ skipped: %s", host, result["detail"])
                return result
            status, detail = install_debs(client, run, deb_files, wet)
            result["status"] = status
            result["action"] = "deb-install"
            result["detail"] = detail
            log.info("[%s] %s — %s", host, status, detail)
            return result

        plan = _PLANS.get(family)
        if plan is None:
            result["status"] = "unsupported"
            result["detail"] = f"unsupported distro family ({pretty})"
            log.warning("[%s] ✗ unsupported: %s", host, pretty)
            return result

        result["action"] = f"{plan['pm']}-upgrade"

        if not wet:
            rc, out, err = run(plan["list"])
            n = _count_lines(out)
            result["updates"] = n
            result["status"] = "updates_available" if n else "up_to_date"
            result["detail"] = out.strip()[:1000]
            log.info("[%s] %s — %d update(s) pending [%s]", host, result["status"], n, pretty)
            return result

        rc, out, err = run(plan["apply"], sudo=sudo)
        if rc == 0:
            result["status"] = "ok_upgraded"
            result["detail"] = out.strip()[-1000:]
            log.info("[%s] ✓ upgraded [%s]", host, pretty)
        else:
            tail = (err or out).strip()
            if sudo and ("a password is required" in tail or "sudo:" in tail.lower()):
                result["status"] = "error_sudo"
                result["detail"] = "sudo needs a password (use --ask-become-pass)"
            else:
                result["status"] = "error"
                result["detail"] = tail[-500:]
            log.error("[%s] ✗ %s: %s", host, result["status"], result["detail"][:160])
        return result
    except Exception as exc:
        result["status"] = f"error: {exc}"
        log.error("[%s] ✗ error: %s", host, exc)
        return result
    finally:
        client.close()


# ---------------------------------------------------------------------------
# Targets I/O (host file OR servers.json)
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
    any_ok = any(r["status"] in (
        "ok_upgraded", "up_to_date", "updates_available", "ok_dry_run") for r in results)
    if any(r["status"].startswith("error") for r in results):
        return EXIT_ERROR
    if any(r["status"] == "updates_available" for r in results):
        return EXIT_WARNING
    if any(r["status"] in ("unreachable", "auth_failed", "unsupported", "skipped")
           or r["status"].startswith("connect_error") for r in results):
        return EXIT_WARNING if any_ok else EXIT_UNKNOWN
    return EXIT_OK


def save_output(results, path, wet):
    if os.path.exists(path):
        bak = path + f".bak_{int(datetime.now().timestamp())}"
        os.rename(path, bak)
        log.info("Previous report backed up: %s", bak)

    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    ok      = [r for r in results if r["status"] in ("ok_upgraded", "ok_dry_run")]
    pending = [r for r in results if r["status"] == "updates_available"]
    clean   = [r for r in results if r["status"] == "up_to_date"]
    failed  = [r for r in results if r["status"].startswith("error") or r["status"] in
               ("unreachable", "auth_failed", "unsupported", "skipped")
               or r["status"].startswith("connect_error")]

    with open(path, "w", encoding="utf-8") as f:
        f.write(f"# mlpm upgrade report — generated {ts}  ({'WET-RUN' if wet else 'DRY-RUN'})\n")
        f.write("=" * 80 + "\n\n")
        f.write("SUMMARY\n")
        f.write(f"  Hosts processed    : {len(results)}\n")
        f.write(f"  ✓ Upgraded         : {len(ok)}\n")
        f.write(f"  ⟳ Updates pending  : {len(pending)}\n")
        f.write(f"  ✓ Up to date       : {len(clean)}\n")
        f.write(f"  ✗ Problems         : {len(failed)}\n")
        f.write("\n" + "=" * 80 + "\n\n")

        def section(title, lst, show_detail=False):
            if not lst:
                return
            f.write(f"--- {title} ({len(lst)}) ---\n")
            for r in lst:
                line = f"  {r['host']:<22} {r['status']:<20} {r['distro']}"
                if r.get("updates") is not None:
                    line += f"  ({r['updates']} pending)"
                f.write(line + "\n")
                if show_detail and r.get("detail"):
                    for dl in r["detail"].splitlines()[:15]:
                        f.write(f"        {dl}\n")
            f.write("\n")

        section("UPGRADED", ok)
        section("UPDATES PENDING", pending, show_detail=True)
        section("UP TO DATE", clean)
        section("PROBLEMS", failed, show_detail=True)

    json_path = os.path.splitext(path)[0] + ".json"
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump({"generated": ts, "wet_run": wet, "results": results},
                  f, indent=2, ensure_ascii=False)

    log.info("TXT report : %s", path)
    log.info("JSON report: %s", json_path)
    log.info("Summary    : %d upgraded | %d pending | %d up-to-date | %d problems",
             len(ok), len(pending), len(clean), len(failed))


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def run_cli(args):
    if paramiko is None:
        log.error("paramiko is required for the CLI. Install: pip install paramiko")
        sys.exit(EXIT_UNKNOWN)

    try:
        targets = load_targets(args.targets, args.user)
    except (FileNotFoundError, ValueError, json.JSONDecodeError) as exc:
        log.error("%s", exc)
        sys.exit(EXIT_UNKNOWN)

    deb_files = None
    if args.deb:
        deb_files = collect_debs(args.deb)
        if not deb_files:
            log.error("No .deb files found at: %s", args.deb)
            sys.exit(EXIT_UNKNOWN)

    password = getpass.getpass(f"SSH password for {args.user}: ") if args.ask_pass else None
    become_pass = getpass.getpass("sudo password: ") if args.ask_become_pass else None
    wet = args.wet_run

    log.info("=" * 60)
    log.info("mlpm — %d host(s), %s%s", len(targets),
             "WET-RUN (applying)" if wet else "DRY-RUN (simulation)",
             f", .deb={args.deb}" if deb_files else "")
    if not wet:
        log.info("Dry-run: no host will be modified. Use --wet-run to apply.")
    log.info("=" * 60)

    results = []
    with ThreadPoolExecutor(max_workers=args.workers) as ex:
        futures = {
            ex.submit(process_host, t, args.port, password, args.key, become_pass, wet, deb_files): t
            for t in targets
        }
        for fut in as_completed(futures):
            t = futures[fut]
            try:
                results.append(fut.result())
            except Exception as exc:
                log.error("[%s] Unhandled exception: %s", t["host"], exc)
                results.append({"host": t["host"], "user": t["user"],
                                "status": f"error: {exc}", "distro": "", "action": "",
                                "updates": None, "detail": "",
                                "timestamp": datetime.now().isoformat()})

    results.sort(key=lambda r: r["host"])
    save_output(results, args.output, wet)
    code = aggregate_exit_code(results)
    log.info("Overall status: %s", {EXIT_OK: "OK", EXIT_WARNING: "WARNING",
                                    EXIT_ERROR: "ERROR", EXIT_UNKNOWN: "UNKNOWN"}[code])
    sys.exit(code)


# ---------------------------------------------------------------------------
# GUI — Server Manager (edits servers.json). Opened only with --gui.
# ---------------------------------------------------------------------------

def run_gui():
    import tkinter as tk
    from tkinter import ttk, messagebox

    class ServerManagerGUI:
        def __init__(self, root):
            self.root = root
            self.root.title("mlpm — Server Manager")
            self.root.geometry("800x600")
            self.config_file = DEFAULT_CONFIG
            self.servers = []

            self.main_frame = ttk.Frame(self.root, padding="10")
            self.main_frame.grid(row=0, column=0, sticky=(tk.W, tk.E, tk.N, tk.S))
            self._create_server_list()
            self._create_input_form()
            self._create_action_frame()
            self.load_servers()

        def _create_server_list(self):
            list_frame = ttk.LabelFrame(self.main_frame, text="Server List", padding="5")
            list_frame.grid(row=0, column=0, columnspan=2, sticky=(tk.W, tk.E, tk.N, tk.S))
            scrollbar = ttk.Scrollbar(list_frame)
            scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
            columns = ("IP", "Username", "Description", "Status")
            self.tree = ttk.Treeview(list_frame, columns=columns, show="headings",
                                     selectmode="browse", height=10)
            for col in columns:
                self.tree.heading(col, text=col)
                self.tree.column(col, width=150)
            self.tree.pack(fill=tk.BOTH, expand=True)
            self.tree.configure(yscrollcommand=scrollbar.set)
            scrollbar.configure(command=self.tree.yview)
            self.tree.bind("<Double-1>", self.on_double_click)

        def on_double_click(self, event):
            sel = self.tree.selection()
            if not sel:
                return
            values = self.tree.item(sel)["values"]
            if values:
                ip, username, desc, status = values
                messagebox.showinfo(
                    "Server Details",
                    f"IP: {ip}\nUsername: {username}\nDescription: {desc}\nStatus: {status}")

        def _create_input_form(self):
            form = ttk.LabelFrame(self.main_frame, text="Server Details", padding="5")
            form.grid(row=1, column=0, columnspan=2, sticky=(tk.W, tk.E), pady=10)
            ttk.Label(form, text="IP:").grid(row=0, column=0, sticky=tk.W, padx=5)
            self.ip_var = tk.StringVar()
            ttk.Entry(form, textvariable=self.ip_var).grid(row=0, column=1, sticky=(tk.W, tk.E), padx=5)
            ttk.Label(form, text="Username:").grid(row=0, column=2, sticky=tk.W, padx=5)
            self.username_var = tk.StringVar()
            ttk.Entry(form, textvariable=self.username_var).grid(row=0, column=3, sticky=(tk.W, tk.E), padx=5)
            ttk.Label(form, text="Description:").grid(row=1, column=0, sticky=tk.W, padx=5)
            self.desc_var = tk.StringVar()
            ttk.Entry(form, textvariable=self.desc_var).grid(row=1, column=1, columnspan=3, sticky=(tk.W, tk.E), padx=5)

        def _create_action_frame(self):
            action = ttk.LabelFrame(self.main_frame, text="Actions", padding="5")
            action.grid(row=2, column=0, columnspan=2, sticky=(tk.W, tk.E), pady=10)
            btn = ttk.Frame(action)
            btn.pack(fill=tk.X, padx=5, pady=5)
            ttk.Button(btn, text="Add", command=self.add_server).pack(side=tk.LEFT, padx=5)
            ttk.Button(btn, text="Update", command=self.update_server).pack(side=tk.LEFT, padx=5)
            ttk.Button(btn, text="Delete", command=self.delete_server).pack(side=tk.LEFT, padx=5)
            ttk.Button(btn, text="Refresh status", command=self.refresh_server_list).pack(side=tk.LEFT, padx=5)
            ttk.Label(action, text="Key bootstrap moved to the 'sshk' tool.").pack(side=tk.LEFT, padx=10)

        def add_server(self):
            ip = self.ip_var.get().strip()
            username = self.username_var.get().strip()
            desc = self.desc_var.get().strip()
            if not ip or not username:
                messagebox.showerror("Error", "IP and Username are required")
                return
            if not self.validate_ip(ip):
                messagebox.showerror("Error", "Invalid IP address format")
                return
            self.servers.append({"ip": ip, "username": username, "description": desc})
            self.save_servers()
            self.refresh_server_list()
            self.clear_form()

        def update_server(self):
            sel = self.tree.selection()
            if not sel:
                messagebox.showwarning("Warning", "Please select a server to update")
                return
            idx = self.tree.index(sel[0])
            ip = self.ip_var.get().strip()
            username = self.username_var.get().strip()
            desc = self.desc_var.get().strip()
            if not self.validate_ip(ip):
                messagebox.showerror("Error", "Invalid IP address format")
                return
            self.servers[idx] = {"ip": ip, "username": username, "description": desc}
            self.save_servers()
            self.refresh_server_list()
            self.clear_form()
            messagebox.showinfo("Success", "Server updated successfully!")

        def delete_server(self):
            sel = self.tree.selection()
            if not sel:
                messagebox.showwarning("Warning", "Please select a server to delete")
                return
            if not messagebox.askyesno("Confirm", "Delete this server?"):
                return
            idx = self.tree.index(sel[0])
            del self.servers[idx]
            self.save_servers()
            self.refresh_server_list()

        def validate_ip(self, ip):
            try:
                parts = ip.split(".")
                return len(parts) == 4 and all(0 <= int(p) <= 255 for p in parts)
            except (AttributeError, TypeError, ValueError):
                return False

        def save_servers(self):
            try:
                with open(self.config_file, "w") as f:
                    json.dump(self.servers, f, indent=4)
            except Exception as exc:
                messagebox.showerror("Error", f"Error saving servers: {exc}")

        def load_servers(self):
            try:
                if os.path.exists(self.config_file):
                    with open(self.config_file) as f:
                        self.servers = json.load(f)
                    self.refresh_server_list()
            except Exception as exc:
                messagebox.showerror("Error", f"Error loading servers: {exc}")

        def refresh_server_list(self):
            # Reachability only — never pushes keys (that is sshk's job).
            for item in self.tree.get_children():
                self.tree.delete(item)
            for s in self.servers:
                status = "Reachable" if host_reachable(s["ip"], 22) else "Unreachable"
                self.tree.insert("", tk.END, values=(
                    s["ip"], s["username"], s.get("description", ""), status))

        def clear_form(self):
            self.ip_var.set("")
            self.username_var.set("")
            self.desc_var.set("")

    root = tk.Tk()
    ServerManagerGUI(root)
    root.mainloop()


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        description="mlpm — cross-distro package upgrader across a host fleet.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument("targets", nargs="?", help="Host-list file or servers.json")
    parser.add_argument("--wet-run", action="store_true", help="Apply upgrades (default: dry-run)")
    parser.add_argument("--deb", default=None, help="A .deb file or directory of .deb files")
    parser.add_argument("--user", default=getpass.getuser(), help="SSH username")
    parser.add_argument("--ask-pass", action="store_true", help="Prompt for an SSH password")
    parser.add_argument("--key", default=None, help="SSH private key file")
    parser.add_argument("--port", type=int, default=22, help="SSH port (default: 22)")
    parser.add_argument("--workers", type=int, default=8, help="Parallel connections (default: 8)")
    parser.add_argument("--ask-become-pass", action="store_true", help="Prompt for a sudo password")
    parser.add_argument("--gui", action="store_true", help="Open the Server Manager GUI")
    parser.add_argument("--log-file", default=None, help="Save log to file")
    parser.add_argument("--output", default="upgrade_report.txt", help="Report file")
    args = parser.parse_args()

    global log
    log = setup_logging(args.log_file)

    if args.gui:
        run_gui()
        return

    if not args.targets:
        parser.error("a targets file is required in CLI mode (or pass --gui)")

    run_cli(args)


if __name__ == "__main__":
    main()
