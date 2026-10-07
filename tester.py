#!/usr/bin/env python3
"""
cron_persistence_hunt.py - Detect unwanted / unknown cron-based persistence on Linux.

Scans:
  /etc/crontab, /etc/cron.d/, /etc/cron.{hourly,daily,weekly,monthly}/,
  /var/spool/cron/crontabs/, /var/spool/cron/, /etc/anacrontab,
  /etc/cron.allow, /etc/cron.deny

Detection layers:
  1. Content heuristics  - download-and-exec, reverse shells, encoded payloads,
                           execution from world-writable dirs, hidden paths, etc.
  2. File heuristics     - bad ownership/permissions, hidden files, recent mtime,
                           binaries in run-parts dirs, user-crontab owner mismatch,
                           files cron silently ignores (attacker staging).
  3. Package ownership   - files under cron dirs not owned by any dpkg/rpm package.
  4. Baseline diff       - new / modified / removed files vs. a known-good snapshot.
  5. Access control      - cron.allow / cron.deny review.

Usage:
  sudo ./cron_persistence_hunt.py                       # scan, human-readable
  sudo ./cron_persistence_hunt.py --json                # JSON for SIEM/RMM
  sudo ./cron_persistence_hunt.py --create-baseline b.json
  sudo ./cron_persistence_hunt.py --baseline b.json     # diff vs known-good
  ./cron_persistence_hunt.py --root /mnt/evidence       # offline image / mount
  --recent-days 7  --min-severity medium  --no-pkg-check

Exit codes: 0 = no findings at/above --fail-on, 1 = findings, 2 = error.
Must run as root for full visibility into /var/spool/cron.
"""

import argparse
import hashlib
import json
import os
import pwd
import grp
import re
import shutil
import stat
import subprocess
import sys
import time
from datetime import datetime, timezone

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

CRON_FILES = ["/etc/crontab", "/etc/anacrontab"]
CRON_DIRS_SYSTEM = ["/etc/cron.d"]                       # crontab format w/ user field
RUN_PARTS_DIRS = ["/etc/cron.hourly", "/etc/cron.daily",
                  "/etc/cron.weekly", "/etc/cron.monthly"]  # executables
USER_SPOOL_DIRS = ["/var/spool/cron/crontabs", "/var/spool/cron"]  # Debian / RHEL
ACL_FILES = ["/etc/cron.allow", "/etc/cron.deny"]

# (regex, severity, description)
CONTENT_RULES = [
    (r"(curl|wget|fetch|lwp-download)\b[^|;&\n]*\|\s*(ba|da|z|k)?sh\b", "critical", "Download piped to shell"),
    (r"(curl|wget)\b.*(-o|-O|--output)\s*\S*\s*[;&]+.*(chmod|sh |bash |\./)", "high", "Download, then execute"),
    (r"\b(curl|wget)\b\s+[^\n]*https?://", "medium", "Network fetch in scheduled job"),
    (r"/dev/(tcp|udp)/", "critical", "Bash /dev/tcp|udp socket (reverse shell pattern)"),
    (r"\b(nc|ncat|netcat)\b[^\n]*\s-(e|c)\b", "critical", "Netcat with exec flag"),
    (r"\bsocat\b[^\n]*(exec|system):", "critical", "Socat exec (reverse/bind shell)"),
    (r"\bmkfifo\b[^\n]*(nc|ncat|sh)\b", "critical", "FIFO-based shell"),
    (r"\bbase64\s+(-d|--decode)\b", "high", "Base64-decoded payload"),
    (r"\b(echo|printf)\s+['\"]?[A-Za-z0-9+/]{40,}={0,2}['\"]?", "high", "Long base64-like blob"),
    (r"\\x[0-9a-fA-F]{2}(\\x[0-9a-fA-F]{2}){7,}", "high", "Hex-escaped payload"),
    (r"\b(python[23]?|perl|ruby|php|node)\b\s+-(c|e|r)\b", "medium", "Inline interpreter code"),
    (r"\b(exec|eval)\b\s*\(", "medium", "Dynamic exec/eval"),
    (r"(^|[\s'\"=;|&])(/tmp|/var/tmp|/dev/shm|/run/shm)/", "high", "Executes/references world-writable dir"),
    (r"(^|[\s'\"=;|&])/(\S*/)?\.[A-Za-z0-9_][^\s/]*", "medium", "Hidden file/dir in path"),
    (r"\bchattr\s+[+-]i\b", "high", "Immutable-bit manipulation"),
    (r"(history\s+-c|unset\s+HISTFILE|HISTFILE=/dev/null|>\s*~?/?\S*\.bash_history)", "high", "History tampering"),
    (r"\b(useradd|adduser|usermod|passwd|chpasswd)\b", "high", "Account manipulation"),
    (r"authorized_keys", "high", "SSH authorized_keys modification"),
    (r"\b(xmrig|minerd|cpuminer|stratum\+tcp|cryptonight|kinsing|kdevtmpfsi)\b", "critical", "Cryptominer indicator"),
    (r"\bchmod\s+(\+x|[0-7]*7[0-7]{2}|u\+s|[2467][0-7]{3})\b", "medium", "chmod to executable/SUID"),
    (r"\bnohup\b|\bsetsid\b|\bdisown\b|\bscreen\s+-dm|\btmux\s+new\S*\s+-d", "medium", "Detached/backgrounded process"),
    (r"https?://\d{1,3}(\.\d{1,3}){3}", "high", "URL to raw IP address"),
    (r"\b(pastebin\.com|transfer\.sh|ngrok\.io|raw\.githubusercontent\.com|githubusercontent|discord(app)?\.com/api/webhooks|t\.me/)", "high", "Known payload-hosting / C2-adjacent domain"),
    (r">\s*/dev/null\s+2>&1\s*$", "info", "Output fully suppressed"),
    (r"\b(iptables|ufw|setenforce\s+0|systemctl\s+(stop|disable)\s+\S*(audit|firewall|apparmor|falcon|sentinel|defender))", "high", "Security control tampering"),
    (r"\bld\.so\.preload\b|\bLD_PRELOAD=", "critical", "LD_PRELOAD hijack"),
]
COMPILED_RULES = [(re.compile(p, re.IGNORECASE), s, d) for p, s, d in CONTENT_RULES]

CRON_SPECIAL = {"@reboot", "@yearly", "@annually", "@monthly", "@weekly",
                "@daily", "@midnight", "@hourly"}
ENV_LINE = re.compile(r"^\s*[A-Za-z_][A-Za-z0-9_]*\s*=")
CRON_D_VALID_NAME = re.compile(r"^[A-Za-z0-9_-]+$")  # Debian cron ignores others


class Hunter:
    def __init__(self, root="/", recent_days=7, pkg_check=True):
        self.root = os.path.abspath(root)
        self.recent_cutoff = time.time() - recent_days * 86400 if recent_days else None
        self.findings = []
        self.inventory = {}  # logical path -> metadata (for baseline)
        self.pkg_tool = None
        if pkg_check and self.root == "/":
            if shutil.which("dpkg-query"):
                self.pkg_tool = "dpkg"
            elif shutil.which("rpm"):
                self.pkg_tool = "rpm"
        self._pkg_cache = {}

    # ---------- helpers ----------
    def real(self, path):
        return os.path.join(self.root, path.lstrip("/")) if self.root != "/" else path

    def add(self, severity, path, rule, detail="", line_no=None):
        self.findings.append({
            "severity": severity, "path": path, "rule": rule,
            "line": line_no, "detail": detail.strip()[:300],
        })

    @staticmethod
    def sha256(path):
        h = hashlib.sha256()
        try:
            with open(path, "rb") as f:
                for chunk in iter(lambda: f.read(65536), b""):
                    h.update(chunk)
            return h.hexdigest()
        except OSError:
            return None

    @staticmethod
    def owner_name(uid):
        try:
            return pwd.getpwuid(uid).pw_name
        except KeyError:
            return str(uid)

    @staticmethod
    def group_name(gid):
        try:
            return grp.getgrgid(gid).gr_name
        except KeyError:
            return str(gid)

    def package_owner(self, path):
        if not self.pkg_tool:
            return "skipped"
        if path in self._pkg_cache:
            return self._pkg_cache[path]
        try:
            if self.pkg_tool == "dpkg":
                r = subprocess.run(["dpkg-query", "-S", path], capture_output=True, text=True, timeout=10)
                owner = r.stdout.split(":")[0].strip() if r.returncode == 0 else None
            else:
                r = subprocess.run(["rpm", "-qf", path], capture_output=True, text=True, timeout=10)
                owner = r.stdout.strip() if r.returncode == 0 and "not owned" not in r.stdout else None
        except (OSError, subprocess.TimeoutExpired):
            owner = "error"
        self._pkg_cache[path] = owner
        return owner

    @staticmethod
    def is_binary(path):
        try:
            with open(path, "rb") as f:
                head = f.read(4096)
            return head.startswith(b"\x7fELF") or b"\x00" in head
        except OSError:
            return False

    # ---------- file-level checks ----------
    def check_file_meta(self, logical, real, expected_owner="root", user_crontab=False):
        try:
            st = os.lstat(real)
        except OSError as e:
            self.add("low", logical, "Unreadable", str(e))
            return None

        if stat.S_ISLNK(st.st_mode):
            target = os.readlink(real)
            self.add("high", logical, "Symlink in cron location", f"-> {target}")
            try:
                st = os.stat(real)
            except OSError:
                self.add("medium", logical, "Dangling symlink", f"-> {target}")
                return None

        if not stat.S_ISREG(st.st_mode):
            if not stat.S_ISDIR(st.st_mode):
                self.add("high", logical, "Non-regular file", oct(st.st_mode))
            return None

        owner = self.owner_name(st.st_uid)
        mode = stat.S_IMODE(st.st_mode)
        meta = {
            "sha256": self.sha256(real), "size": st.st_size, "mode": oct(mode),
            "owner": owner, "group": self.group_name(st.st_gid),
            "mtime": datetime.fromtimestamp(st.st_mtime, timezone.utc).isoformat(),
        }
        self.inventory[logical] = meta

        base = os.path.basename(logical)
        if base.startswith("."):
            self.add("high", logical, "Hidden file in cron location")
        if mode & stat.S_IWOTH:
            self.add("critical", logical, "World-writable", meta["mode"])
        elif mode & stat.S_IWGRP and not user_crontab:
            self.add("medium", logical, "Group-writable", f"{meta['mode']} group={meta['group']}")
        if mode & (stat.S_ISUID | stat.S_ISGID):
            self.add("high", logical, "SUID/SGID bit set", meta["mode"])

        if user_crontab:
            # crontab file should be named after its owner (root-owned is ok on some distros)
            if owner not in (base, "root"):
                self.add("high", logical, "User crontab owner mismatch", f"file={base} owner={owner}")
            try:
                pwd.getpwnam(base)
            except KeyError:
                if self.root == "/":
                    self.add("high", logical, "Crontab for non-existent user", base)
        elif owner != expected_owner:
            self.add("high", logical, f"Not owned by {expected_owner}", f"owner={owner}")

        if self.recent_cutoff and st.st_mtime > self.recent_cutoff:
            self.add("medium", logical, "Recently modified", meta["mtime"])
        if self.recent_cutoff and st.st_ctime > self.recent_cutoff and st.st_mtime < self.recent_cutoff - 86400:
            # ctime newer than mtime by >1d -> possible timestomp or perm change
            self.add("medium", logical, "ctime much newer than mtime (timestomp/chmod?)",
                     f"mtime={meta['mtime']} ctime={datetime.fromtimestamp(st.st_ctime, timezone.utc).isoformat()}")
        return meta

    # ---------- content checks ----------
    def scan_content(self, logical, real, kind):
        """kind: system (has user field), user, anacron, script"""
        try:
            with open(real, "r", errors="replace") as f:
                lines = f.read().splitlines()
        except OSError as e:
            self.add("low", logical, "Unreadable", str(e))
            return

        for i, raw in enumerate(lines, 1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if kind != "script" and ENV_LINE.match(line):
                self.check_env(logical, i, line)
                continue
            if kind == "script" and i == 1 and line.startswith("#!"):
                continue

            cmd = line
            if kind in ("system", "user"):
                cmd = self.check_schedule(logical, i, line, kind)
                if cmd is None:
                    continue
            elif kind == "anacron":
                parts = line.split(None, 3)
                if len(parts) == 4:
                    cmd = parts[3]
                    if "run-parts" not in cmd:
                        self.add("medium", logical, "Non-standard anacron job", line, i)

            for rx, sev, desc in COMPILED_RULES:
                if rx.search(cmd):
                    self.add(sev, logical, desc, raw, i)

    def check_env(self, logical, i, line):
        key, _, val = line.partition("=")
        key, val = key.strip(), val.strip().strip("'\"")
        if key == "PATH":
            for p in val.split(":"):
                if p in ("", ".") or p.startswith(("/tmp", "/var/tmp", "/dev/shm", "/home")) or "/." in p:
                    self.add("high", logical, "Suspicious PATH entry", line, i)
                    break
        elif key in ("SHELL",) and val not in ("/bin/sh", "/bin/bash", "/usr/bin/bash", "/usr/bin/sh"):
            self.add("medium", logical, "Non-standard SHELL", line, i)
        elif key in ("LD_PRELOAD", "LD_LIBRARY_PATH", "BASH_ENV", "ENV"):
            self.add("critical", logical, f"{key} set in cron env", line, i)
        elif key == "MAILTO" and val in ("", '""'):
            self.add("low", logical, "MAILTO disabled (output hidden)", line, i)

    def check_schedule(self, logical, i, line, kind):
        parts = line.split()
        if parts[0].startswith("@"):
            spec = parts[0]
            if spec not in CRON_SPECIAL:
                self.add("medium", logical, "Unknown @schedule", line, i)
            rest = parts[1:]
            if spec == "@reboot":
                self.add("high", logical, "@reboot job (boot persistence)", line, i)
        else:
            if len(parts) < 6:
                self.add("low", logical, "Malformed cron line", line, i)
                return None
            fields, rest = parts[:5], parts[5:]
            if fields[0] in ("*", "*/1") and fields[1] == "*":
                self.add("medium", logical, "Runs every minute", line, i)
        if kind == "system":
            if not rest:
                return None
            user, rest = rest[0], rest[1:]
            if user == "root":
                pass
            elif self.root == "/":
                try:
                    pwd.getpwnam(user)
                except KeyError:
                    self.add("high", logical, "Job runs as non-existent user", line, i)
        return " ".join(rest)

    # ---------- location walkers ----------
    def scan_cron_file(self, path, kind):
        real = self.real(path)
        if not os.path.exists(real) and not os.path.islink(real):
            return
        if self.check_file_meta(path, real) is not None:
            self.scan_content(path, real, kind)

    def scan_cron_d(self, d):
        real_d = self.real(d)
        if not os.path.isdir(real_d):
            return
        self.check_dir_perms(d, real_d)
        for name in sorted(os.listdir(real_d)):
            logical, real = f"{d}/{name}", os.path.join(real_d, name)
            if os.path.isdir(real) and not os.path.islink(real):
                self.add("medium", logical, "Unexpected subdirectory")
                continue
            if name == ".placeholder":
                continue
            if not CRON_D_VALID_NAME.match(name):
                self.add("low", logical, "Filename ignored by Debian cron (staging?)",
                         "names with '.' or other chars are skipped by Debian/Ubuntu cron")
            if self.check_file_meta(logical, real) is not None:
                self.scan_content(logical, real, "system")
                self.check_pkg(logical)

    def scan_run_parts(self, d):
        real_d = self.real(d)
        if not os.path.isdir(real_d):
            return
        self.check_dir_perms(d, real_d)
        for name in sorted(os.listdir(real_d)):
            logical, real = f"{d}/{name}", os.path.join(real_d, name)
            if name == ".placeholder" or os.path.isdir(real):
                continue
            meta = self.check_file_meta(logical, real)
            if meta is None:
                continue
            if self.is_binary(real):
                self.add("high", logical, "Compiled binary in run-parts dir")
                continue
            if not os.access(real, os.X_OK) and self.root == "/":
                self.add("info", logical, "Not executable (run-parts will skip)")
            self.scan_content(logical, real, "script")
            self.check_pkg(logical)

    def scan_user_spool(self, d, seen):
        real_d = self.real(d)
        if not os.path.isdir(real_d):
            return
        self.check_dir_perms(d, real_d, spool=True)
        for name in sorted(os.listdir(real_d)):
            logical, real = f"{d}/{name}", os.path.join(real_d, name)
            if os.path.isdir(real) and not os.path.islink(real):
                continue  # e.g. /var/spool/cron/crontabs handled separately
            if real in seen:
                continue
            seen.add(real)
            if name.startswith("tmp.") or name.endswith((".tmp", "~", ".swp")):
                self.add("medium", logical, "Leftover temp file in spool")
            self.add("info", logical, "User crontab present", f"user={name}")
            if self.check_file_meta(logical, real, user_crontab=True) is not None:
                self.scan_content(logical, real, "user")

    def check_dir_perms(self, logical, real, spool=False):
        try:
            st = os.stat(real)
        except OSError:
            return
        mode = stat.S_IMODE(st.st_mode)
        if mode & stat.S_IWOTH and not (spool and mode & stat.S_ISVTX):
            self.add("critical", logical, "World-writable cron directory", oct(mode))
        if self.owner_name(st.st_uid) != "root":
            self.add("high", logical, "Cron directory not owned by root",
                     f"owner={self.owner_name(st.st_uid)}")

    def check_pkg(self, logical):
        owner = self.package_owner(logical)
        if owner is None:
            self.add("medium", logical, "Not owned by any package",
                     "custom/admin job or dropped by an attacker - verify")

    def scan_acl(self):
        allow_r, deny_r = self.real("/etc/cron.allow"), self.real("/etc/cron.deny")
        has_allow, has_deny = os.path.isfile(allow_r), os.path.isfile(deny_r)
        for path, real in (("/etc/cron.allow", allow_r), ("/etc/cron.deny", deny_r)):
            if not os.path.isfile(real):
                continue
            self.check_file_meta(path, real)
            try:
                users = [l.strip() for l in open(real, errors="replace")
                         if l.strip() and not l.strip().startswith("#")]
            except OSError:
                continue
            for u in users:
                if self.root == "/":
                    try:
                        pw = pwd.getpwnam(u)
                    except KeyError:
                        self.add("medium", path, "Lists non-existent user", u)
                        continue
                    if path.endswith("allow") and pw.pw_uid < 1000 and u != "root" \
                            and pw.pw_shell.endswith(("nologin", "false")):
                        self.add("high", path, "Service account allowed cron", f"{u} (shell={pw.pw_shell})")
            if path.endswith("allow"):
                self.add("info", path, "cron.allow users", ", ".join(users) or "(empty: root only)")
            elif not users:
                self.add("low", path, "cron.deny is empty", "all users may use crontab (unless cron.allow exists)")
        if not has_allow and not has_deny:
            self.add("low", "/etc/cron.allow", "No cron.allow or cron.deny",
                     "distro default applies - often every user (or root only on Debian); "
                     "CIS recommends a root-owned cron.allow")
        elif has_allow and has_deny:
            self.add("info", "/etc/cron.deny", "cron.deny ignored because cron.allow exists")

    # ---------- driver ----------
    def run(self):
        self.scan_cron_file("/etc/crontab", "system")
        for d in CRON_DIRS_SYSTEM:
            self.scan_cron_d(d)
        for d in RUN_PARTS_DIRS:
            self.scan_run_parts(d)
        seen = set()
        for d in USER_SPOOL_DIRS:
            self.scan_user_spool(d, seen)
        self.scan_cron_file("/etc/anacrontab", "anacron")
        self.scan_acl()
        return self.findings

    def diff_baseline(self, baseline):
        old = baseline.get("files", {})
        for path, meta in self.inventory.items():
            if path not in old:
                self.add("high", path, "NEW since baseline", f"sha256={meta['sha256']}")
            elif old[path]["sha256"] != meta["sha256"]:
                self.add("high", path, "MODIFIED since baseline",
                         f"{old[path]['sha256'][:16]}.. -> {meta['sha256'][:16]}..")
            elif (old[path]["mode"], old[path]["owner"]) != (meta["mode"], meta["owner"]):
                self.add("medium", path, "Perms/owner changed since baseline",
                         f"{old[path]['mode']}/{old[path]['owner']} -> {meta['mode']}/{meta['owner']}")
        for path in old:
            if path not in self.inventory:
                self.add("low", path, "REMOVED since baseline")


def main():
    ap = argparse.ArgumentParser(description="Hunt for unwanted cron persistence.")
    ap.add_argument("--root", default="/", help="Alternate root (mounted image/evidence)")
    ap.add_argument("--json", action="store_true", help="JSON output")
    ap.add_argument("--baseline", help="Compare against baseline JSON")
    ap.add_argument("--create-baseline", metavar="FILE", help="Write known-good baseline and exit")
    ap.add_argument("--recent-days", type=int, default=7, help="Flag files modified in last N days (0=off)")
    ap.add_argument("--min-severity", default="low", choices=SEVERITY_ORDER, help="Hide findings below this")
    ap.add_argument("--fail-on", default="medium", choices=SEVERITY_ORDER, help="Exit 1 at/above this severity")
    ap.add_argument("--no-pkg-check", action="store_true", help="Skip dpkg/rpm ownership lookups")
    args = ap.parse_args()

    if os.geteuid() != 0 and args.root == "/":
        print("[!] Not root: /var/spool/cron contents will likely be unreadable.", file=sys.stderr)

    h = Hunter(args.root, args.recent_days, pkg_check=not args.no_pkg_check)
    h.run()

    host = os.uname().nodename
    if args.create_baseline:
        with open(args.create_baseline, "w") as f:
            json.dump({"host": host, "root": args.root,
                       "created": datetime.now(timezone.utc).isoformat(),
                       "files": h.inventory}, f, indent=2)
        print(f"[+] Baseline of {len(h.inventory)} files written to {args.create_baseline}")
        print("    Review the scan below before trusting this as known-good.\n")

    if args.baseline:
        try:
            with open(args.baseline) as f:
                h.diff_baseline(json.load(f))
        except (OSError, ValueError) as e:
            print(f"[!] Could not load baseline: {e}", file=sys.stderr)
            sys.exit(2)

    floor = SEVERITY_ORDER[args.min_severity]
    shown = sorted((f for f in h.findings if SEVERITY_ORDER[f["severity"]] >= floor),
                   key=lambda f: (-SEVERITY_ORDER[f["severity"]], f["path"], f["line"] or 0))

    if args.json:
        print(json.dumps({"host": host, "scanned": datetime.now(timezone.utc).isoformat(),
                          "files_inventoried": len(h.inventory), "findings": shown}, indent=2))
    else:
        colors = {"critical": "\033[1;41m", "high": "\033[1;31m", "medium": "\033[33m",
                  "low": "\033[36m", "info": "\033[2m"}
        reset = "\033[0m" if sys.stdout.isatty() else ""
        if not sys.stdout.isatty():
            colors = {k: "" for k in colors}
        print(f"== Cron persistence hunt: {host} (root={args.root}) ==")
        print(f"   files inventoried: {len(h.inventory)}   findings shown: {len(shown)}\n")
        for f in shown:
            loc = f"{f['path']}:{f['line']}" if f["line"] else f["path"]
            print(f"{colors[f['severity']]}[{f['severity'].upper():8}]{reset} {loc}")
            print(f"           {f['rule']}")
            if f["detail"]:
                print(f"           > {f['detail']}")
        counts = {s: sum(1 for f in h.findings if f["severity"] == s) for s in SEVERITY_ORDER}
        print("\nSummary: " + "  ".join(f"{s}={c}" for s, c in reversed(counts.items())))

    worst = max((SEVERITY_ORDER[f["severity"]] for f in h.findings), default=-1)
    sys.exit(1 if worst >= SEVERITY_ORDER[args.fail_on] else 0)


if __name__ == "__main__":
    main()
