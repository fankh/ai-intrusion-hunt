"""Shared helpers for the ai-intrusion-hunt scripts. Python 3.6+ standard library only.

Rules every script follows:
- read-only: nothing on the host is changed except the hunt's own baseline/output files;
- no network traffic;
- a secret value is never printed: findings carry the rule name, the location, the length and a
  12-character SHA-256 fingerprint, so the same secret can be matched across hosts without showing it;
- every timestamp is written in UTC, and each run records the host's own time zone.
"""
import base64
import hashlib
import ipaddress
import json
import os
import re
import socket
import sys
import time
from datetime import datetime, timedelta, timezone

VERSION = "0.2.0"
SEVERITIES = ("info", "low", "medium", "high")

# ----------------------------------------------------------------------------- secrets
# (name, regex, group holding the secret value). Order matters: specific rules first.
SECRET_RULES = [
    ("private-key", re.compile(r"-----BEGIN ((?:RSA|OPENSSH|EC|DSA|PGP|ENCRYPTED) )?PRIVATE KEY( BLOCK)?-----"), 0),
    ("anthropic-key", re.compile(r"\b(sk-ant-[A-Za-z0-9_\-]{20,})"), 1),
    ("openai-key", re.compile(r"\b(sk-(?:proj-|svcacct-)?[A-Za-z0-9_\-]{32,})"), 1),
    ("google-api-key", re.compile(r"\b(AIza[0-9A-Za-z_\-]{35})"), 1),
    ("aws-access-key-id", re.compile(r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b"), 1),
    ("aws-secret-key", re.compile(r"(?i)aws_?secret_?access_?key[\"']?\s*[:=]\s*[\"']?([A-Za-z0-9/+=]{40})"), 1),
    ("azure-storage-key", re.compile(r"AccountKey=([A-Za-z0-9+/=]{80,})"), 1),
    ("github-token", re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{36,})"), 1),
    ("gitlab-token", re.compile(r"\b(glpat-[A-Za-z0-9_\-]{20,})"), 1),
    ("slack-token", re.compile(r"\b(xox[abposr]-[A-Za-z0-9\-]{10,})"), 1),
    ("jwt", re.compile(r"\b(eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,})"), 1),
    ("url-with-password", re.compile(r"\b[a-z][a-z0-9+.\-]*://[^:/\s@]+:([^@\s/]{4,})@[^\s]+"), 1),
    ("password-assignment", re.compile(
        r"(?i)\b(?:password|passwd|pwd|secret|token|api[_\-]?key|client[_\-]?secret)[\"']?\s*[:=]\s*[\"']?([^\s\"',;]{8,})"), 1),
]
# Values that are obviously placeholders, not secrets
PLACEHOLDER = re.compile(r"(?i)^(\$\{?[A-Z_]+\}?|<[^>]+>|x{6,}|\*{4,}|changeme|example|your[_\-]?.*|none|null|true|false|redacted)$")

# Environment-variable names that usually hold a secret
SECRET_ENV_NAME = re.compile(r"(?i)(pass(word|wd)?|secret|token|api[_\-]?key|private[_\-]?key|credential|auth)")


def fingerprint(value):
    if isinstance(value, str):
        value = value.encode("utf-8", "replace")
    return hashlib.sha256(value).hexdigest()[:12]


def find_secrets(text):
    """Yield (rule, fingerprint, length, line_no) for every secret-looking value. Never yields the value."""
    for line_no, line in enumerate(text.splitlines(), 1):
        if len(line) > 20000:
            line = line[:20000]
        taken = []
        for rule, rx, grp in SECRET_RULES:
            for m in rx.finditer(line):
                span = m.span(grp)
                if any(s <= span[0] < e for s, e in taken):
                    continue
                val = m.group(grp)
                if rule in ("password-assignment", "url-with-password") and PLACEHOLDER.match(val):
                    continue
                taken.append(span)
                yield rule, fingerprint(val), len(val), line_no


# ----------------------------------------------------------------------------- time
def utc_now():
    return datetime.now(timezone.utc)


def iso(dt):
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def host_tz():
    off = -time.altzone if time.localtime().tm_isdst > 0 else -time.timezone
    name = os.environ.get("TZ") or ""
    try:
        if not name and os.path.islink("/etc/localtime"):
            name = os.readlink("/etc/localtime").split("zoneinfo/")[-1]
        elif not name and os.path.exists("/etc/timezone"):
            name = open("/etc/timezone").read().strip()
    except OSError:
        pass
    return name or time.tzname[0], off


_MONTHS = {m: i for i, m in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), 1)}
_ISO_RX = re.compile(r"^(\d{4})-(\d\d)-(\d\d)[T ](\d\d):(\d\d):(\d\d)(?:[.,]\d+)?(Z|[+\-]\d\d:?\d\d)?")


def parse_log_time(stamp, local_offset_s, now=None):
    try:
        return _parse_log_time(stamp, local_offset_s, now)
    except (ValueError, IndexError, OverflowError):
        return None


def _parse_log_time(stamp, local_offset_s, now=None):
    """Parse a syslog ('Mar 14 06:50:01') or ISO ('2025-03-14T06:50:01.12+09:00') stamp to an aware UTC datetime.
    Syslog stamps carry no year or zone: the host's offset is applied and the year is chosen so the time is not
    in the future."""
    now = now or utc_now()
    m = _ISO_RX.match(stamp)
    if m:
        y, mo, d, h, mi, s = (int(x) for x in m.groups()[:6])
        tz = m.group(7)
        if tz in (None, ""):
            off = timedelta(seconds=local_offset_s)
        elif tz == "Z":
            off = timedelta(0)
        else:
            sign = -1 if tz[0] == "-" else 1
            t = tz[1:].replace(":", "")
            off = sign * timedelta(hours=int(t[:2]), minutes=int(t[2:]))
        return datetime(y, mo, d, h, mi, s, tzinfo=timezone(off)).astimezone(timezone.utc)
    parts = stamp.split()
    if len(parts) >= 3 and parts[0] in _MONTHS:
        hms = (parts[2].split(".")[0].split(":") + ["0", "0"])[:3]
        h, mi, s = (int(x) for x in hms)
        tz = timezone(timedelta(seconds=local_offset_s))
        for y in (now.year, now.year - 1):
            dt = datetime(y, _MONTHS[parts[0]], int(parts[1]), h, mi, s, tzinfo=tz)
            if dt <= now + timedelta(days=1):
                return dt.astimezone(timezone.utc)
    return None


# ----------------------------------------------------------------------------- allowlist
class Allowlist:
    """File format, one entry per line ('#' starts a comment):
        login   10.10.0.0/16        staff and VPN ranges logins may come from
        egress  203.0.113.0/24      outbound destinations that are normal
        account deploy-bot          accounts expected to log in from many places (no spread alert)
        port    8080                listening ports that are expected
    Private ranges are NOT trusted automatically for logins: attackers often move laterally from inside the network."""

    def __init__(self, path=None):
        self.login, self.egress, self.accounts, self.ports = [], [], set(), set()
        self.path = path
        if path:
            for raw in open(path, encoding="utf-8"):
                line = raw.split("#", 1)[0].split()
                if len(line) < 2:
                    continue
                kind, val = line[0].lower(), line[1]
                if kind in ("login", "egress"):
                    getattr(self, kind).append(ipaddress.ip_network(val, strict=False))
                elif kind == "account":
                    self.accounts.add(val)
                elif kind == "port":
                    self.ports.add(int(val))

    @staticmethod
    def _in(ip, nets):
        try:
            a = ipaddress.ip_address(ip.split("%")[0])
        except ValueError:
            return False
        if getattr(a, "ipv4_mapped", None):
            a = a.ipv4_mapped
        return any(a.version == n.version and a in n for n in nets)

    def login_ok(self, ip):
        return self._in(ip, self.login)

    def egress_ok(self, ip):
        try:
            a = ipaddress.ip_address(ip.split("%")[0])
        except ValueError:
            return True
        if getattr(a, "ipv4_mapped", None):
            a = a.ipv4_mapped
        if a.is_loopback or a.is_private or a.is_link_local or a.is_multicast:
            return True
        return self._in(ip, self.egress)


# ----------------------------------------------------------------------------- output
class Emitter:
    def __init__(self, out_path, tool):
        self.host = socket.gethostname()
        self.tool = tool
        self.fh = open(out_path, "a", encoding="utf-8") if out_path and out_path != "-" else sys.stdout
        self.counts = {s: 0 for s in SEVERITIES}
        self.skipped = []
        tzname, off = host_tz()
        self.emit("meta", "info", "run", "hunt run started", tool=tool, host_tz=tzname, host_utc_offset_s=off,
                  euid=os.geteuid(), kernel=os.uname().release)

    def emit(self, _kind, _severity, _check, _title, ts=None, **detail):
        rec = {"ts_utc": iso(ts) if ts else iso(utc_now()), "host": self.host, "tool": self.tool, "kind": _kind,
               "severity": _severity, "check": _check, "title": _title, "detail": detail}
        self.fh.write(json.dumps(rec, ensure_ascii=False, sort_keys=True) + "\n")
        if _kind == "finding":
            self.counts[_severity] += 1

    def finding(self, _severity, _check, _title, **detail):
        self.emit("finding", _severity, _check, _title, **detail)

    def skip(self, check, why):
        self.skipped.append((check, why))
        self.emit("meta", "info", check, "check skipped", reason=why)

    def close(self):
        self.emit("meta", "info", "run", "hunt run finished", counts=self.counts, skipped=len(self.skipped))
        if self.fh is not sys.stdout:
            self.fh.close()
        s = ", ".join("%s %d" % (k, self.counts[k]) for k in reversed(SEVERITIES))
        sys.stderr.write("[%s] %s findings: %s\n" % (self.tool, self.host, s))
        for c, why in self.skipped:
            sys.stderr.write("  skipped %s: %s\n" % (c, why))


# ----------------------------------------------------------------------------- small utils
def read_text(path, limit=50 * 1024 * 1024):
    """Read a file without updating its access time where possible (keeps 'when was this read' evidence)."""
    fd = None
    try:
        try:
            fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOATIME", 0))
        except PermissionError:
            fd = os.open(path, os.O_RDONLY)  # O_NOATIME needs ownership or root
        chunks, left = [], limit
        while left > 0:
            b = os.read(fd, min(left, 1 << 20))
            if not b:
                break
            chunks.append(b)
            left -= len(b)
        data = b"".join(chunks)
    except (OSError, IOError):
        return None
    finally:
        if fd is not None:
            os.close(fd)
    return data.decode("utf-8", "replace")


def bounded_walk(top, skip_names=(), max_depth=8, deadline=None, same_fs=True):
    """os.walk that stays on one filesystem, skips named directories, limits depth and stops at a deadline.
    Yields (dirpath, filenames). Sets bounded_walk.timed_out when it stopped early."""
    bounded_walk.timed_out = False
    try:
        dev = os.lstat(top).st_dev
    except OSError:
        return
    base = top.rstrip("/").count("/")
    for dp, dns, fns in os.walk(top):
        if deadline and time.time() > deadline:
            bounded_walk.timed_out = True
            return
        keep = []
        for d in dns:
            if d in skip_names:
                continue
            full = os.path.join(dp, d)
            try:
                st = os.lstat(full)
            except OSError:
                continue
            if same_fs and st.st_dev != dev:
                continue
            keep.append(d)
        dns[:] = keep if dp.count("/") - base < max_depth else []
        yield dp, fns


bounded_walk.timed_out = False


def ssh_key_fingerprint(b64blob):
    """OpenSSH-style SHA256 fingerprint of a public key blob (as in `ssh-keygen -lf`)."""
    try:
        raw = base64.b64decode(b64blob.encode(), validate=True)
    except Exception:
        return None
    return "SHA256:" + base64.b64encode(hashlib.sha256(raw).digest()).decode().rstrip("=")


def home_dirs():
    """(user, uid, home, shell) for every passwd entry with an existing home directory."""
    out = []
    for line in (read_text("/etc/passwd") or "").splitlines():
        p = line.split(":")
        if len(p) >= 7 and os.path.isdir(p[5]):
            out.append((p[0], int(p[2]), p[5], p[6]))
    return out


def pids():
    return sorted(int(p) for p in os.listdir("/proc") if p.isdigit())


def proc_cmdline(pid):
    t = read_text("/proc/%d/cmdline" % pid, 65536)
    return (t or "").replace("\x00", " ").strip()


def proc_exe(pid):
    try:
        return os.readlink("/proc/%d/exe" % pid)
    except OSError:
        return None


def proc_comm(pid):
    return (read_text("/proc/%d/comm" % pid, 256) or "").strip()


def proc_user(pid):
    try:
        return os.stat("/proc/%d" % pid).st_uid
    except OSError:
        return None


def sockets():
    """Parse /proc/net/tcp{,6}. Returns list of dicts: state, local ip/port, remote ip/port, inode."""
    res = []
    for fam in ("tcp", "tcp6"):
        t = read_text("/proc/net/" + fam)
        if not t:
            continue
        for line in t.splitlines()[1:]:
            f = line.split()
            if len(f) < 10:
                continue
            lip, lport = _hexaddr(f[1]); rip, rport = _hexaddr(f[2])
            res.append({"state": {"0A": "LISTEN", "01": "ESTABLISHED"}.get(f[3], f[3]), "lip": lip, "lport": lport,
                        "rip": rip, "rport": rport, "inode": f[9]})
    return res


def _hexaddr(s):
    addr, port = s.split(":")
    b = bytes.fromhex(addr)
    if len(b) == 4:
        ip = socket.inet_ntop(socket.AF_INET, b[::-1])
    else:
        ip = socket.inet_ntop(socket.AF_INET6, b"".join(b[i:i + 4][::-1] for i in range(0, 16, 4)))
    return ip, int(port, 16)


def inode_to_pid():
    """Map socket inode -> pid (needs root to see other users' processes)."""
    m = {}
    for pid in pids():
        try:
            for fd in os.listdir("/proc/%d/fd" % pid):
                try:
                    link = os.readlink("/proc/%d/fd/%s" % (pid, fd))
                except OSError:
                    continue
                if link.startswith("socket:["):
                    m[link[8:-1]] = pid
        except OSError:
            continue
    return m
