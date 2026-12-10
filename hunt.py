#!/usr/bin/env python3
"""Per-host hunt for ongoing or recent intrusion activity that staff may not know about.

Read-only. Run as root for full coverage (without root, checks that need it are reported as skipped).
First run writes a baseline (accounts, keys, sudoers, listeners, cron/systemd, SUID files); later runs
report what changed since then, so the findings are "new things nobody approved", not a list of everything.

Usage:
  sudo python3 hunt.py --allowlist allowlist.conf --out /tmp/hunt-$(hostname).jsonl
  sudo python3 hunt.py --days 14 --state /var/lib/ai-intrusion-hunt
  sudo python3 hunt.py --update-baseline         # accept the current state as normal
Options for testing: --auth-log FILE (read this file instead of the system logs)
"""
import argparse
import glob
import gzip
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
from collections import defaultdict
from datetime import timedelta

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ihlib  # noqa: E402
from ihlib import Allowlist, Emitter, read_text  # noqa: E402

TUNNEL_TOOLS = {"chisel", "frpc", "frps", "ngrok", "ligolo", "ligolo-ng", "gost", "iox", "rathole",
                "revsocks", "ssf", "npc", "nps", "ew", "earthworm", "venom", "stowaway", "socat", "ncat", "pwncat",
                "reverse_ssh", "rsocx", "bore", "zrok"}
# Legitimate remote-access agents that are still worth knowing about if nobody approved them
REMOTE_AGENTS = {"cloudflared", "tailscaled", "zerotier-one", "anydesk", "teamviewerd", "rustdesk", "ngrok-agent"}
ATTACK_TOOLS = {"nmap", "masscan", "zmap", "fscan", "nuclei", "hydra", "medusa", "kerbrute", "linpeas.sh", "linpeas",
                "pspy", "pspy64", "les.sh", "crackmapexec", "netexec", "nxc", "impacket", "responder", "mimipenguin",
                "lazagne", "naabu", "katana", "sliver", "msfconsole", "meterpreter"}
# Scanners security teams commonly run: reported low so they can be confirmed, not raised as an attack
OWN_TOOLS = {"gitleaks", "trufflehog", "httpx", "osv-scanner", "trivy", "grype"}

HUNT_HISTORY = [
    ("hunt-llm-keys", re.compile(r"(?i)(sk-ant|anthropic|openai|sk-proj|AIza|api[_-]?key)")),
    ("hunt-cloud-keys", re.compile(r"(?i)(AKIA|aws_secret|\.aws/credentials|azure.*(secret|key)|gcloud.*(token|key))")),
    ("hunt-ssh-keys", re.compile(r"(?i)(id_rsa|id_ed25519|\.pem\b|authorized_keys|known_hosts)")),
    ("hunt-kube", re.compile(r"(?i)(\.kube/config|kubeconfig|admin\.conf|/etc/kubernetes)")),
    ("hunt-env-files", re.compile(r"(?i)(\.env\b|application(-\w+)?\.(ya?ml|properties)|/proc/\d+/environ)")),
    ("recursive-secret-grep", re.compile(r"(?i)grep\s+(-\w*r\w*|--recursive).*(pass|secret|token|key)")),
    ("find-secret-files", re.compile(r"(?i)find\s+/.*-name.*(\.pem|id_rsa|\.key|\.env|config|\.kdbx|\.sql)")),
    ("db-dump", re.compile(r"(?i)(mysqldump|pg_dump|mongodump|redis-cli.*(keys|dump)|select\s+.*from\s+.*(user|credential|secret))")),
    ("heap-dump", re.compile(r"(?i)(jmap\s+-dump|jcmd\s+\S+\s+GC\.heap_dump|gcore\b|actuator/(heapdump|env))")),
    ("container-secrets", re.compile(r"(?i)(docker\s+(inspect|exec\b.*\benv\b)|kubectl\s+(get|describe)\s+secrets?)")),
    ("internal-scan", re.compile(r"(?i)(\bnmap\b|masscan|fscan|for\s+\w+\s+in\s+.*(seq|\{\d+\.\.).*(ssh|nc\b|/dev/tcp))")),
    ("reverse-tunnel", re.compile(r"(?i)(ssh\s+.*-[a-zA-Z]*R\s|RemoteForward|chisel|frpc|ngrok|ligolo|socat\s+.*tcp)")),
    ("history-tamper", re.compile(r"(?i)(history\s+-c|unset\s+HISTFILE|HISTFILE=/dev/null|HISTSIZE=0|ln\s+-sf?\s+/dev/null\s+\S*history|shred\s+.*history)")),
    ("download-exec", re.compile(r"(?i)(curl|wget)\s+[^|;]*\|\s*(ba)?sh|/dev/tcp/")),
]


def main(argv=None):
    ap = argparse.ArgumentParser(prog="hunt", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--allowlist", help="allowlist file (see allowlist.example.conf)")
    ap.add_argument("--days", type=int, default=30, help="how far back to read logs and file times (default 30)")
    ap.add_argument("--state", default="/var/lib/ai-intrusion-hunt", help="baseline directory")
    ap.add_argument("--out", default="-", help="JSON lines output file (default stdout)")
    ap.add_argument("--init-baseline", action="store_true", help="save the current state as the first baseline (only on a host checked by hand)")
    ap.add_argument("--update-baseline", action="store_true", help="replace the baseline with the current state")
    ap.add_argument("--baseline-sha256", help="expected SHA-256 of the baseline file (kept off the host); a mismatch is reported")
    ap.add_argument("--max-ips-per-account", type=int, default=3, help="distinct login sources before an account is flagged")
    ap.add_argument("--auth-log", action="append", help="read this auth log instead of the system ones (testing)")
    ap.add_argument("--no-suid", action="store_true", help="skip the SUID file walk")
    a = ap.parse_args(argv)

    allow = Allowlist(a.allowlist)
    em = Emitter(a.out, "hunt")
    tzname, off = ihlib.host_tz()
    root = os.geteuid() == 0
    if not root:
        em.skip("root", "not running as root: other users' processes, keys and logs may be missing")
    if not a.allowlist:
        em.skip("allowlist", "no allowlist given: every login source is reported as unknown")
    since = ihlib.utc_now() - timedelta(days=a.days)

    def safe(name, fn, *args):
        try:
            return fn(*args)
        except Exception as e:  # one broken check must not cost the rest of the host run
            em.emit("meta", "info", name, "check failed", error="%s: %s" % (type(e).__name__, str(e)[:200]))
            return None

    safe("logins", check_logins, em, allow, a, off, since)
    safe("processes", check_processes, em, allow)
    safe("network", check_network, em, allow)
    snap = {}
    snap["accounts"] = safe("accounts", check_accounts, em)
    snap["sudoers"] = safe("sudoers", check_sudoers, em)
    snap["authorized_keys"] = safe("authorized_keys", check_keys, em, since)
    snap["sshd"] = safe("sshd", check_sshd, em)
    snap["persistence"] = safe("persistence", check_persistence, em, since)
    snap["listeners"] = safe("listeners", lambda: sorted({"%s:%d" % (s["lip"], s["lport"]) for s in ihlib.sockets() if s["state"] == "LISTEN"}))
    snap["suid"] = [] if a.no_suid else safe("suid", suid_files, em)
    safe("history", check_history, em)
    safe("baseline", compare_baseline, em, a, snap, allow)
    em.close()
    return dict(em.counts)


# ----------------------------------------------------------------------------- logins
LOGIN_RX = re.compile(r"sshd(?:-session)?\[\d+\]: Accepted (\S+) for (\S+) from (\S+) port \d+(?: ssh2)?(?:: (\S+) (SHA256:\S+))?")
FAIL_RX = re.compile(r"sshd(?:-session)?\[\d+\]: (?:Failed \S+ for (?:invalid user )?(\S+)|Invalid user (\S+)) from (\S+)")
SUDO_RX = re.compile(r"sudo(?:\[\d+\])?:\s+(\S+) : .*COMMAND=(\S+)")


def _log_lines(a):
    if a.auth_log:
        for p in a.auth_log:
            for line in (read_text(p) or "").splitlines():
                yield line
        return
    files = sorted(glob.glob("/var/log/auth.log*") + glob.glob("/var/log/secure*"))
    if files:
        for p in files:
            try:
                if p.endswith(".gz"):
                    with gzip.open(p, "rt", encoding="utf-8", errors="replace") as f:
                        for line in f:
                            yield line.rstrip("\n")
                else:
                    for line in (read_text(p) or "").splitlines():
                        yield line
            except OSError:
                continue
        return
    try:  # journald-only hosts
        out = subprocess.run(["journalctl", "--no-pager", "-o", "short-iso", "--since", "-%dd" % a.days,
                              "_COMM=sshd", "+", "_COMM=sshd-session", "+", "_COMM=sudo"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                             timeout=120).stdout.decode("utf-8", "replace")
        for line in out.splitlines():
            yield line
    except (OSError, subprocess.SubprocessError):
        return


def _stamp(line):
    m = ihlib._ISO_RX.match(line)
    if m:
        return m.group(0)
    return " ".join(line.split()[:3])


def check_logins(em, allow, a, off, since):
    seen_any = False
    by_acct = defaultdict(set)
    fails = defaultdict(int)
    accepted = []
    for line in _log_lines(a):
        seen_any = True
        if "sshd" not in line and "sudo" not in line:
            continue
        ts = ihlib.parse_log_time(_stamp(line), off)
        if ts is None or ts < since:
            continue
        m = LOGIN_RX.search(line)
        if m:
            method, user, ip, ktype, kfp = m.groups()
            accepted.append((ts, method, user, ip, kfp))
            continue
        m = FAIL_RX.search(line)
        if m:
            fails[(m.group(1) or m.group(2), m.group(3))] += 1
            continue
        m = SUDO_RX.search(line)
        if m:
            em.emit("event", "info", "sudo", "sudo command", ts=ts, user=m.group(1), command=os.path.basename(m.group(2)))
    if not seen_any:
        em.skip("logins", "no readable auth log or journal")
        return
    for ts, method, user, ip, kfp in accepted:
        known = allow.login_ok(ip)
        em.emit("event", "info", "ssh-login", "ssh login accepted", ts=ts, user=user, src=ip, method=method,
                key_fp=kfp, src_allowed=known)
        by_acct[user].add(ip)
        if not known:
            prior = sum(n for (u, i), n in fails.items() if i == ip)
            em.finding("high" if method == "password" else "medium", "login-unknown-source",
                       "successful SSH login from a source outside the allowlist", user=user, src=ip, method=method,
                       key_fp=kfp, failures_from_src=prior, at_utc=ihlib.iso(ts),
                       note="zero failures before success means the credential was already known" if prior == 0 else "")
    for user, ips in by_acct.items():
        if len(ips) > a.max_ips_per_account and user not in allow.accounts:
            em.finding("high", "login-many-sources", "one account logged in from many different sources",
                       user=user, distinct_sources=len(ips), sources=sorted(ips)[:30])
    for (user, ip), n in fails.items():
        if n >= 20 and not allow.login_ok(ip):
            em.finding("low", "login-brute-force", "many failed SSH logins", user=user, src=ip, failures=n)


# ----------------------------------------------------------------------------- processes
def check_processes(em, allow):
    for pid in ihlib.pids():
        if pid == os.getpid():
            continue
        exe = ihlib.proc_exe(pid)
        cmd = ihlib.proc_cmdline(pid)
        comm = ihlib.proc_comm(pid)
        uid = ihlib.proc_user(pid)
        if not cmd and not exe:
            continue
        base = {"pid": pid, "uid": uid, "comm": comm, "exe": exe, "cmdline": _mask_cmd(cmd)[:300]}
        if exe and (exe.startswith("/memfd:") or exe.endswith(" (deleted)")):
            em.finding("high", "proc-fileless", "process running from memory or a deleted file", **base)
        elif exe and re.match(r"^/(tmp|dev/shm|var/tmp|run/user/\d+)/", exe):
            em.finding("high", "proc-tmp-exec", "process running from a temporary directory", **base)
        argv0 = os.path.basename(cmd.split(" ", 1)[0]) if cmd else ""
        names = {comm, argv0, os.path.basename(exe or "")} - {""}
        if names & ATTACK_TOOLS:
            em.finding("high", "proc-attack-tool", "scanner or attack tool is running", **base)
        elif names & OWN_TOOLS:
            em.finding("low", "proc-security-tool", "security scanner is running (confirm it is ours)", **base)
        elif names & TUNNEL_TOOLS:
            em.finding("high", "proc-tunnel-tool", "tunnelling or relay tool is running", **base)
        elif names & REMOTE_AGENTS:
            em.finding("low", "proc-remote-agent", "remote-access agent is running (confirm it is approved)", **base)
        if argv0 in ("ssh", "autossh") and re.search(r"(^|\s)-[a-zA-Z]*[RDw]\b|RemoteForward|DynamicForward", cmd):
            em.finding("high", "proc-ssh-tunnel", "ssh client with a reverse/dynamic tunnel", **base)
        if re.search(r"(bash|sh)\s+-i\s*[<>&]|/dev/tcp/|nc\s+(-\w+\s+)*-e\s|mkfifo\s+\S+;", cmd):
            em.finding("high", "proc-reverse-shell", "command line looks like a reverse shell", **base)


def _mask_cmd(cmd):
    out = re.sub(r"(?i)(\s-p|--password[= ]|password=|passwd=|token=|secret=)(\S{3,})", r"\1***", cmd)
    for rx in [r[1] for r in ihlib.SECRET_RULES]:
        out = rx.sub("***", out)
    return out


# ----------------------------------------------------------------------------- network
def check_network(em, allow):
    socks = ihlib.sockets()
    if not socks:
        em.skip("network", "/proc/net/tcp not readable")
        return
    i2p = ihlib.inode_to_pid()
    sshd_names = ("sshd", "sshd-session")
    for s in socks:
        pid = i2p.get(s["inode"])
        comm = ihlib.proc_comm(pid) if pid else ""
        cmd = _mask_cmd(ihlib.proc_cmdline(pid))[:200] if pid else ""
        if s["state"] == "LISTEN":
            if comm in sshd_names and s["lport"] != 22 and s["lport"] not in allow.ports:
                em.finding("high", "net-sshd-forward", "sshd session is listening on an extra port (reverse forward)",
                           port=s["lport"], bind=s["lip"], pid=pid, cmdline=cmd)
        elif s["state"] == "ESTABLISHED":
            if s["lport"] == 22 and comm in sshd_names and not allow.login_ok(s["rip"]):
                em.finding("high", "net-ssh-session-unknown", "live SSH session from a source outside the allowlist",
                           src=s["rip"], pid=pid)
            elif s["rport"] not in (0,) and not allow.egress_ok(s["rip"]) and s["lport"] not in (22,):
                em.finding("medium", "net-egress-unknown", "outbound connection to an address outside the egress allowlist",
                           dst="%s:%d" % (s["rip"], s["rport"]), pid=pid, comm=comm, cmdline=cmd)
    if os.geteuid() != 0:
        em.skip("network-owners", "without root, socket owners of other users are unknown")


# ----------------------------------------------------------------------------- accounts / sudo / keys
def check_accounts(em):
    accts = []
    for line in (read_text("/etc/passwd") or "").splitlines():
        p = line.split(":")
        if len(p) < 7:
            continue
        accts.append("%s:%s:%s" % (p[0], p[2], p[6]))
        if p[2] == "0" and p[0] != "root":
            em.finding("high", "account-uid0", "account other than root has uid 0", user=p[0])
    shadow = read_text("/etc/shadow")
    if shadow is None:
        em.skip("shadow", "/etc/shadow not readable")
    else:
        for line in shadow.splitlines():
            p = line.split(":")
            if len(p) > 1 and p[1] == "":
                em.finding("high", "account-empty-password", "account with an empty password", user=p[0])
    return sorted(accts)


def _sudoers_files():
    files = ["/etc/sudoers"] + sorted(glob.glob("/etc/sudoers.d/*"))
    return [f for f in files if os.path.isfile(f)]


def check_sudoers(em):
    entries = []
    readable = False
    for f in _sudoers_files():
        t = read_text(f)
        if t is None:
            continue
        readable = True
        for n, line in enumerate(t.splitlines(), 1):
            s = line.strip()
            if not s or s.startswith("#") and not s.startswith("#include"):
                continue
            entries.append("%s: %s" % (f, re.sub(r"\s+", " ", s)))
            if "NOPASSWD" in s and not s.startswith("Defaults"):
                who = s.split()[0]
                em.finding("medium", "sudo-nopasswd", "password-free sudo rule", file=f, line=n, who=who,
                           all_commands=bool(re.search(r"NOPASSWD:\s*ALL\b", s)))
    if not readable:
        em.skip("sudoers", "sudoers not readable")
    return entries


def _key_files():
    out = []
    for user, uid, home, shell in ihlib.home_dirs():
        for name in ("authorized_keys", "authorized_keys2"):
            p = os.path.join(home, ".ssh", name)
            if os.path.isfile(p):
                out.append((user, p))
    return out


def check_keys(em, since):
    inv = []
    files = _key_files()
    for user, p in files:
        t = read_text(p)
        if t is None:
            em.skip("authorized_keys", "cannot read %s" % p)
            continue
        try:
            mtime = ihlib.datetime.fromtimestamp(os.stat(p).st_mtime, ihlib.timezone.utc)
        except OSError:
            mtime = None
        for line in t.splitlines():
            m = re.search(r"(ssh-(?:rsa|ed25519|dss)|ecdsa-sha2-\S+|sk-\S+@openssh\.com)\s+([A-Za-z0-9+/=]{40,})(\s+.*)?$", line)
            if not m:
                continue
            fp = ihlib.ssh_key_fingerprint(m.group(2))
            opts = line[:m.start()].strip()
            inv.append("%s %s %s" % (user, fp, m.group(1)))
            em.emit("inventory", "info", "ssh-key", "authorized key", user=user, file=p, key_fp=fp, key_type=m.group(1),
                    comment=(m.group(3) or "").strip()[:60], options=opts[:80])
        if mtime and mtime >= since:
            em.finding("medium", "key-file-recent", "authorized_keys changed recently", user=user, file=p,
                       modified_utc=ihlib.iso(mtime))
    return sorted(inv)


def check_sshd(em):
    t = read_text("/etc/ssh/sshd_config")
    if t is None:
        em.skip("sshd_config", "not readable")
        return []
    conf = []
    for f in ["/etc/ssh/sshd_config"] + sorted(glob.glob("/etc/ssh/sshd_config.d/*.conf")):
        for line in (read_text(f) or "").splitlines():
            s = line.split("#", 1)[0].strip()
            if s:
                conf.append(s)
    low = [c.lower() for c in conf]
    if any(c.startswith("permitrootlogin yes") for c in low):
        em.finding("medium", "sshd-root-password", "sshd allows root login with a password")
    if any(c.startswith("passwordauthentication yes") for c in low):
        em.finding("low", "sshd-password-auth", "sshd accepts passwords (stolen passwords work from anywhere)")
    for c in conf:
        if c.lower().startswith("authorizedkeysfile") and c.split()[1:] not in (
                [".ssh/authorized_keys"], [".ssh/authorized_keys", ".ssh/authorized_keys2"]):
            em.finding("medium", "sshd-keyfile-custom", "sshd reads keys from a non-default location", value=c)
    return conf


# ----------------------------------------------------------------------------- persistence
PERSIST_GLOBS = ["/etc/crontab", "/etc/cron.d/*", "/etc/cron.hourly/*", "/etc/cron.daily/*", "/etc/cron.weekly/*",
                 "/etc/cron.monthly/*", "/var/spool/cron/*", "/var/spool/cron/crontabs/*", "/etc/anacrontab",
                 "/etc/systemd/system/*.service", "/etc/systemd/system/*.timer", "/etc/systemd/system/*/*.service",
                 "/lib/systemd/system/*.service", "/usr/lib/systemd/system/*.service", "/etc/rc.local",
                 "/etc/profile", "/etc/profile.d/*", "/etc/bash.bashrc", "/etc/ld.so.preload", "/etc/environment",
                 "/etc/update-motd.d/*", "/etc/pam.d/*", "/etc/ssh/sshrc", "/root/.bashrc", "/root/.profile",
                 "/home/*/.bashrc", "/home/*/.profile", "/home/*/.config/systemd/user/*.service",
                 "/root/.config/systemd/user/*.service", "/home/*/.config/autostart/*", "/etc/xdg/autostart/*"]


def check_persistence(em, since):
    snap = {}
    for g in PERSIST_GLOBS:
        for p in glob.glob(g):
            if not os.path.isfile(p):
                continue
            try:
                st = os.stat(p)
                h = hashlib.sha256(open(p, "rb").read()).hexdigest()[:16]
            except OSError:
                continue
            snap[p] = h
            mt = ihlib.datetime.fromtimestamp(st.st_mtime, ihlib.timezone.utc)
            if mt >= since:
                em.finding("medium", "persist-recent", "startup/scheduler file changed recently", file=p,
                           modified_utc=ihlib.iso(mt))
    pre = read_text("/etc/ld.so.preload")
    if pre and pre.strip():
        em.finding("high", "persist-ld-preload", "/etc/ld.so.preload is in use (libraries injected into every process)",
                   entries=[l.strip() for l in pre.splitlines() if l.strip()][:10])
    return snap


def suid_files(em, budget_s=120):
    out = []
    deadline = ihlib.time.time() + budget_s
    skip = {"proc", "sys", "docker", "containerd", "kubelet", "overlay2", "snapd", "snap", "lxc", "lxd"}
    for top in ("/usr", "/bin", "/sbin", "/opt", "/home", "/tmp", "/var", "/srv", "/root"):
        if not os.path.isdir(top) or os.path.islink(top):
            continue
        for dp, fns in ihlib.bounded_walk(top, skip, max_depth=12, deadline=deadline):
            for fn in fns:
                p = os.path.join(dp, fn)
                try:
                    st = os.lstat(p)
                except OSError:
                    continue
                if stat.S_ISREG(st.st_mode) and st.st_mode & stat.S_ISUID:
                    out.append(p)
                    if re.match(r"^/(tmp|var/tmp|dev/shm|home)/", p):
                        em.finding("high", "suid-unusual", "SUID file in a user-writable location", file=p,
                                   owner_uid=st.st_uid)
        if ihlib.bounded_walk.timed_out:
            em.skip("suid", "time budget of %ds used up; SUID list incomplete" % budget_s)
            break
    return sorted(out)


# ----------------------------------------------------------------------------- history
def check_history(em):
    for user, uid, home, shell in ihlib.home_dirs():
        for name in (".bash_history", ".zsh_history", ".ash_history", ".sh_history", ".python_history",
                     ".mysql_history", ".psql_history", ".rediscli_history"):
            p = os.path.join(home, name)
            if os.path.islink(p):
                em.finding("medium", "history-link", "shell history is a symlink (often to /dev/null)", user=user,
                           file=p, target=os.readlink(p))
                continue
            t = read_text(p)
            if t is None:
                continue
            hits = defaultdict(list)
            for n, line in enumerate(t.splitlines(), 1):
                for rule, rx in HUNT_HISTORY:
                    if rx.search(line):
                        hits[rule].append(n)
                secrets = list(ihlib.find_secrets(line))
                for rule, fp, ln, _ in secrets:
                    hits["secret-in-history:" + rule].append(n)
            for rule, lines in hits.items():
                sev = "medium"
                if rule.startswith(("hunt-", "recursive", "find-secret", "heap-dump", "history-tamper", "reverse-tunnel",
                                    "download-exec")):
                    sev = "high" if len(lines) >= 2 or rule in ("history-tamper", "reverse-tunnel") else "medium"
                em.finding(sev, "history-" + rule.split(":")[0], "shell history matches '%s'" % rule, user=user, file=p,
                           matches=len(lines), lines=lines[:15])


# ----------------------------------------------------------------------------- baseline
def compare_baseline(em, a, snap, allow):
    path = os.path.join(a.state, "baseline.json")
    old = None
    raw = None
    try:
        raw = open(path, "rb").read()
        old = json.loads(raw.decode("utf-8"))
    except (OSError, ValueError):
        pass
    if raw is not None:
        digest = hashlib.sha256(raw).hexdigest()
        em.emit("meta", "info", "baseline", "baseline in use", path=path, sha256=digest, saved_utc=(old or {}).get("saved_utc"))
        if a.baseline_sha256 and a.baseline_sha256 != digest:
            em.finding("high", "baseline-tampered", "baseline file does not match the copy kept off the host", path=path)
    if old and not (a.update_baseline or a.init_baseline):
        for key in ("accounts", "sudoers", "authorized_keys", "sshd", "listeners", "suid"):
            if snap.get(key) is None:
                continue
            new = set(snap.get(key) or []) - set(old.get(key) or [])
            gone = set(old.get(key) or []) - set(snap.get(key) or [])
            if key == "listeners":
                new = {x for x in new if int(x.rsplit(":", 1)[1]) not in allow.ports}
            for x in sorted(new):
                em.finding("high" if key in ("accounts", "sudoers", "authorized_keys", "suid") else "medium",
                           "baseline-new-" + key, "new since baseline: " + key, item=x, baseline_utc=old.get("saved_utc"))
            if key in ("authorized_keys", "accounts", "sudoers"):
                for x in sorted(gone):
                    em.finding("low", "baseline-removed-" + key, "removed since baseline: " + key, item=x)
        op, np_ = old.get("persistence", {}), snap.get("persistence") or {}
        for p in sorted(set(np_) - set(op)):
            em.finding("high", "baseline-new-persistence", "new startup/scheduler file since baseline", file=p)
        for p in sorted(set(np_) & set(op)):
            if np_[p] != op[p]:
                em.finding("high", "baseline-changed-persistence", "startup/scheduler file changed since baseline", file=p)
        return
    if not (a.init_baseline or a.update_baseline):
        em.skip("baseline", "no baseline yet: review this run, then save one with --init-baseline")
        return
    if old and a.init_baseline and not a.update_baseline:
        em.skip("baseline", "baseline already exists; use --update-baseline to replace it")
        return
    try:
        os.makedirs(a.state, mode=0o700, exist_ok=True)
        snap["saved_utc"] = ihlib.iso(ihlib.utc_now())
        data = json.dumps(snap, indent=1, sort_keys=True).encode("utf-8")
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        os.write(fd, data)
        os.close(fd)
        em.emit("meta", "info", "baseline", "baseline saved", path=path, sha256=hashlib.sha256(data).hexdigest(),
                note="keep this sha256 off the host and pass it back with --baseline-sha256")
    except OSError as e:
        em.skip("baseline", "cannot write %s: %s" % (path, e))


if __name__ == "__main__":
    main()
