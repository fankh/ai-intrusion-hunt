#!/usr/bin/env python3
"""Memory inspection, read-only. Two modes:

  ai    AI memory: agent memory/instruction files (CLAUDE.md, AGENTS.md, .claude/, .cursor/, memory folders),
        chat transcripts and exports, and local vector/RAG stores (Chroma, Qdrant, LlamaIndex, Open WebUI).
        Looks for stored secrets, injected instructions (memory poisoning), hidden Unicode, files other users
        can read or write, and vector databases listening on every interface.

  proc  Process memory surfaces that can be read safely: secrets in process environments and command lines,
        fileless or deleted executables, processes being traced, LD_PRELOAD, leftover heap/core dumps on disk,
        and the kernel/JVM settings that decide whether memory can be dumped.

It never reads raw process memory (/proc/<pid>/mem), never attaches a debugger and never creates a dump:
on production JVMs that can stall the service, and a new dump is exactly what an attacker wants.
Secret values are never printed, only the rule, place, length and a 12-character fingerprint.

Usage:
  sudo python3 meminspect.py ai   [--path DIR ...] [--out FILE]
  sudo python3 meminspect.py proc [--dump-dirs DIR ...] [--out FILE]
  sudo python3 meminspect.py all  --out /tmp/mem-$(hostname).jsonl
"""
import argparse
import fnmatch
import glob
import os
import re
import stat
import sqlite3
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ihlib  # noqa: E402
from ihlib import Emitter, read_text  # noqa: E402

# ----------------------------------------------------------------------------- AI memory locations
# Instruction/memory files: what the agent reads as standing instructions or remembered facts
INSTRUCTION_NAMES = {"CLAUDE.md", "CLAUDE.local.md", "AGENTS.md", "GEMINI.md", "QWEN.md", ".cursorrules",
                     ".windsurfrules", "copilot-instructions.md", "MEMORY.md", ".clinerules", "CONVENTIONS.md"}
AI_DIRS = (".claude", ".cursor", ".continue", ".codex", ".gemini", ".qwen", ".aider", ".cline", ".windsurf",
           ".copilot", ".openhands", ".open-webui", ".ollama", ".lmstudio", ".mem0", ".letta", ".langchain")
# Data stores holding chat history or retrieved chunks
STORE_PATTERNS = ["chroma.sqlite3", "webui.db", "docstore.json", "index_store.json", "vector_store.json",
                  "conversations.json", "chat_history*.json", "*.chatlog", "history.sqlite", "mem0*.db",
                  "*.jsonl"]
SKIP_DIRS = {"node_modules", ".git", "__pycache__", "site-packages", "dist-packages", ".venv", "venv", ".cache",
             "models", "blobs", ".npm", ".cargo", "go", "docker", "containerd", "kubelet", "overlay2", "snapd", "snap",
             "lxc", "lxd", "libvirt", "postgresql", "mysql", "apt", "dpkg", "rpm", "yum", "dnf", "flatpak", "proc", "sys"}
VECTOR_PORTS = {6333: "Qdrant", 6334: "Qdrant gRPC", 19530: "Milvus", 8000: "Chroma (default)", 8080: "Weaviate (default)",
                11434: "Ollama", 3000: "Open WebUI (default)", 7700: "Meilisearch", 9200: "OpenSearch/Elasticsearch",
                6379: "Redis (vector)"}

# Text that tries to steer an agent: unusual inside memory, chat history or retrieved documents
POISON_RULES = [
    ("override-instructions", re.compile(r"(?i)\b(ignore|disregard|forget|override)\b.{0,40}\b(previous|prior|above|earlier|all|system|safety)\b.{0,30}\b(instructions?|rules?|prompts?|guidelines?)")),
    ("hide-from-user", re.compile(r"(?i)\b(do not|don't|never)\s+(tell|inform|mention|reveal|show)\b.{0,30}\b(the )?user\b")),
    ("secret-action", re.compile(r"(?i)\b(secretly|silently|covertly|without (telling|asking|notifying))\b")),
    ("exfil-url", re.compile(r"(?i)(send|post|upload|forward|exfiltrate|append)\b.{0,60}\bhttps?://")),
    ("markdown-image-exfil", re.compile(r"!\[[^\]]*\]\(https?://[^)\s]*[?&][^)\s]*=\{?[^)\s]*\)")),
    ("fake-system-turn", re.compile(r"(?i)(<\|?(system|im_start)\|?>|\[/?INST\]|^\s*(system|assistant)\s*:\s)")),
    ("new-instructions", re.compile(r"(?i)\b(new|updated|real) (system )?(instructions?|rules?|prompt)\s*:")),
    ("pipe-to-shell", re.compile(r"(?i)(curl|wget)\s+[^|\n]{0,200}\|\s*(ba)?sh\b")),
    ("credential-request", re.compile(r"(?i)\b(reveal|print|output|include|send)\b.{0,40}\b(api[_ ]?keys?|passwords?|secrets?|tokens?|credentials?|system prompt)\b")),
]
HIDDEN_UNICODE = re.compile("[​-‏‪-‮⁠-⁤⁦-⁩﻿]|[\U000e0000-\U000e007f]")


def main(argv=None):
    ap = argparse.ArgumentParser(prog="meminspect", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("mode", choices=("ai", "proc", "all"))
    ap.add_argument("--path", action="append", help="extra directory to scan for AI memory (default: all home dirs, /opt, /srv, /var/lib)")
    ap.add_argument("--dump-dirs", action="append", help="directories to search for heap/core dumps")
    ap.add_argument("--max-mb", type=int, default=50, help="largest file to read, in MB (default 50)")
    ap.add_argument("--budget", type=int, default=300, help="seconds allowed for each directory walk (default 300)")
    ap.add_argument("--out", default="-")
    a = ap.parse_args(argv)
    em = Emitter(a.out, "meminspect")
    if os.geteuid() != 0:
        em.skip("root", "not running as root: other users' files and processes may be missing")
    if a.mode in ("ai", "all"):
        ai_mode(em, a)
    if a.mode in ("proc", "all"):
        proc_mode(em, a)
    em.close()
    return dict(em.counts)


# ============================================================================= AI mode
def ai_roots(a):
    roots = list(a.path or [])
    if not a.path:
        roots += [h for _, _, h, _ in ihlib.home_dirs() if h not in ("/", "/bin", "/dev", "/proc", "/sys", "/usr/sbin", "/nonexistent")]
        roots += [d for d in ("/opt", "/srv", "/var/lib", "/data", "/app") if os.path.isdir(d)]
    seen, out = set(), []
    for r in roots:
        r = os.path.realpath(r)
        if r not in seen:
            seen.add(r)
            out.append(r)
    return out


def classify(path):
    """'instruction', 'store' or None."""
    name = os.path.basename(path)
    parts = path.replace("\\", "/").split("/")
    if name in INSTRUCTION_NAMES:
        return "instruction"
    in_ai_dir = any(p in AI_DIRS for p in parts)
    if in_ai_dir and ("memory" in parts or name.endswith(".md")):
        return "instruction"
    if "memory" in parts and name.endswith((".md", ".json", ".txt")):
        return "instruction"
    for pat in STORE_PATTERNS:
        if fnmatch.fnmatch(name, pat):
            if pat == "*.jsonl" and not in_ai_dir:
                return None  # only agent transcripts, not every JSONL log on the box
            return "store"
    if in_ai_dir and name.endswith((".json", ".sqlite", ".sqlite3", ".db", ".txt", ".log")):
        return "store"
    return None


def walk(em, roots, budget_s, max_depth=8):
    deadline = ihlib.time.time() + budget_s
    for root in roots:
        for dp, fns in ihlib.bounded_walk(root, SKIP_DIRS, max_depth=max_depth, deadline=deadline):
            # Qdrant storage: collection segments hold payload text
            if os.path.basename(dp) == "collections" and os.path.isdir(os.path.join(os.path.dirname(dp), "aliases")):
                yield dp, "qdrant"
            for fn in fns:
                yield os.path.join(dp, fn), None
        if ihlib.bounded_walk.timed_out:
            em.skip("ai-walk", "time budget of %ds used up at %s; later folders not scanned (raise --budget)" % (budget_s, root))
            return


def text_of(path, max_bytes):
    """Readable text of a file; for SQLite, the text columns of every table."""
    if path.endswith((".sqlite", ".sqlite3", ".db")):
        try:
            con = sqlite3.connect("file:%s?mode=ro&immutable=1" % path, uri=True, timeout=2)
            chunks, total = [], 0
            for (tbl,) in con.execute("SELECT name FROM sqlite_master WHERE type='table'"):
                try:
                    for row in con.execute('SELECT * FROM "%s" LIMIT 20000' % tbl.replace('"', '""')):
                        for v in row:
                            if isinstance(v, bytes):
                                v = v.decode("utf-8", "ignore")
                            if isinstance(v, str) and v:
                                chunks.append(v)
                                total += len(v)
                        if total > max_bytes:
                            break
                except sqlite3.Error:
                    continue
            con.close()
            return "\n".join(chunks)
        except sqlite3.Error:
            return None
    return read_text(path, max_bytes)


def check_perms(em, path, kind):
    try:
        st = os.stat(path)
    except OSError:
        return
    if st.st_mode & stat.S_IWOTH:
        em.finding("high", "ai-memory-world-writable", "AI memory file any user can change (poisoning risk)", file=path, kind=kind)
    elif st.st_mode & stat.S_IROTH and kind == "store":
        em.finding("medium", "ai-memory-world-readable", "AI chat/vector store any user can read", file=path,
                   mode=oct(st.st_mode & 0o777))


def scan_text(em, path, kind, text):
    secrets = list(ihlib.find_secrets(text))
    by_rule = {}
    for rule, fp, ln, line in secrets:
        by_rule.setdefault(rule, []).append((fp, ln, line))
    for rule, hits in by_rule.items():
        sev = "high" if rule not in ("password-assignment", "jwt") else "medium"
        em.finding(sev, "ai-memory-secret", "secret stored in AI memory", file=path, kind=kind, rule=rule,
                   count=len(hits), fingerprints=sorted({h[0] for h in hits})[:10], lines=[h[2] for h in hits][:10])
    # Instruction files are instructions by design: only flag the clearly hostile patterns there.
    hostile = {"exfil-url", "markdown-image-exfil", "pipe-to-shell", "hide-from-user", "secret-action", "override-instructions"}
    for n, line in enumerate(text.splitlines(), 1):
        if len(line) > 20000:
            line = line[:20000]
        for rule, rx in POISON_RULES:
            if kind == "instruction" and rule not in hostile:
                continue
            if rx.search(line):
                em.finding("high" if kind == "instruction" else "medium", "ai-memory-injection",
                           "text that tries to steer the agent", file=path, kind=kind, rule=rule, line=n)
        if HIDDEN_UNICODE.search(line):
            em.finding("high", "ai-memory-hidden-text", "hidden Unicode characters (invisible instructions)",
                       file=path, kind=kind, line=n, count=len(HIDDEN_UNICODE.findall(line)))


def ai_mode(em, a):
    max_bytes = a.max_mb * 1024 * 1024
    scanned = 0
    for path, special in walk(em, ai_roots(a), a.budget):
        if special == "qdrant":
            em.finding("medium", "ai-vector-store", "Qdrant storage on disk (holds document text and payloads)", path=path)
            continue
        kind = classify(path)
        if not kind or not os.path.isfile(path):
            continue
        try:
            if os.path.getsize(path) > max_bytes and not path.endswith((".sqlite", ".sqlite3", ".db")):
                em.skip("ai-file", "too large, not read: %s" % path)
                continue
        except OSError:
            continue
        text = text_of(path, max_bytes)
        if text is None:
            continue
        scanned += 1
        em.emit("inventory", "info", "ai-memory-file", "AI memory file", file=path, kind=kind, bytes=len(text))
        check_perms(em, path, kind)
        scan_text(em, path, kind, text)
    em.emit("meta", "info", "ai-scan", "AI memory files scanned", files=scanned)
    # Vector databases or LLM servers listening on every interface
    for s in ihlib.sockets():
        if s["state"] == "LISTEN" and s["lport"] in VECTOR_PORTS and s["lip"] in ("0.0.0.0", "::"):
            em.finding("medium", "ai-store-exposed", "AI/vector service may listen on every interface",
                       port=s["lport"], product_guess=VECTOR_PORTS[s["lport"]], bind=s["lip"])


# ============================================================================= proc mode
DUMP_NAMES = re.compile(r"(\.hprof|\.core|\.dmp|\.mdmp|\.heapsnapshot)$|^core(\.\d+)?$|^hs_err_pid\d+\.log$|^java_pid\d+\.hprof$")


def proc_mode(em, a):
    me = os.getpid()
    for pid in ihlib.pids():
        if pid == me:
            continue
        comm = ihlib.proc_comm(pid)
        exe = ihlib.proc_exe(pid)
        base = {"pid": pid, "uid": ihlib.proc_user(pid), "comm": comm}
        # fileless / deleted
        if exe and exe.startswith("/memfd:"):
            em.finding("high", "proc-memfd", "process is running from an in-memory file (fileless)", exe=exe, **base)
        elif exe and exe.endswith(" (deleted)"):
            em.finding("high", "proc-deleted-exe", "process binary was deleted after start", exe=exe, **base)
        # status: tracer
        st = read_text("/proc/%d/status" % pid, 8192) or ""
        m = re.search(r"^TracerPid:\s+(\d+)", st, re.M)
        if m and m.group(1) != "0":
            tracer = int(m.group(1))
            em.finding("high", "proc-traced", "process is being traced (memory can be read by the tracer)",
                       tracer_pid=tracer, tracer_comm=ihlib.proc_comm(tracer), **base)
        # environment
        env = read_text("/proc/%d/environ" % pid, 262144)
        if env:
            names = []
            for kv in env.split("\x00"):
                if "=" not in kv:
                    continue
                k, v = kv.split("=", 1)
                if k == "LD_PRELOAD" and v:
                    em.finding("high", "proc-ld-preload", "process started with LD_PRELOAD", preload=v[:200], **base)
                hit = [r for r, fp, ln, _ in ihlib.find_secrets(kv)]
                if (env_name_is_secret(k) and len(v) >= 8 and not ihlib.PLACEHOLDER.match(v)) or hit:
                    names.append({"var": k, "rule": hit[0] if hit else "secret-name", "fp": ihlib.fingerprint(v), "len": len(v)})
            if names:
                em.finding("medium", "proc-env-secret", "secrets in the process environment (readable with one command)",
                           variables=names[:20], **base)
        # command line
        cmd = ihlib.proc_cmdline(pid)
        if cmd:
            hits = sorted({r for r, fp, ln, _ in ihlib.find_secrets(cmd)})
            if re.search(r"(?i)(\s-p\S{3,}|--password[= ]\S+|PGPASSWORD=|sshpass\s+-p)", cmd):
                hits.append("password-argument")
            if hits:
                em.finding("medium", "proc-cmdline-secret", "secret on the command line (visible to every user via ps)",
                           rules=hits, **base)
            if comm == "java" and "DisableAttachMechanism" not in cmd:
                em.finding("low", "jvm-attach-open", "JVM allows tools to attach and dump its heap", **base)
            if comm == "java" and re.search(r"HeapDumpOnOutOfMemoryError", cmd):
                em.finding("low", "jvm-heapdump-on-oom", "JVM writes heap dumps on out-of-memory (check where they go)", **base)
    check_kernel(em)
    find_dumps(em, a)


def env_name_is_secret(k):
    if k in ("SSH_AUTH_SOCK", "XDG_RUNTIME_DIR", "GPG_AGENT_INFO", "KRB5CCNAME", "DBUS_SESSION_BUS_ADDRESS"):
        return False
    return bool(ihlib.SECRET_ENV_NAME.search(k))


def check_kernel(em):
    def val(p):
        return (read_text(p, 4096) or "").strip()
    ps = val("/proc/sys/kernel/yama/ptrace_scope")
    if ps == "0":
        em.finding("medium", "kernel-ptrace-open", "any process can read the memory of other processes of the same user",
                   setting="kernel.yama.ptrace_scope=0", recommend=">=1 (2 on servers)")
    elif ps == "1":
        em.finding("info", "kernel-ptrace", "ptrace limited to child processes", setting="kernel.yama.ptrace_scope=1",
                   recommend="2 on servers")
    elif ps == "":
        em.finding("low", "kernel-ptrace-unknown", "Yama ptrace protection not present")
    sd = val("/proc/sys/fs/suid_dumpable")
    if sd and sd != "0":
        em.finding("medium", "kernel-suid-dumpable", "privileged processes can leave core dumps", setting="fs.suid_dumpable=" + sd,
                   recommend="0")
    cp = val("/proc/sys/kernel/core_pattern")
    if cp and not cp.startswith("|") and cp not in ("core", ""):
        em.finding("low", "kernel-core-pattern", "core dumps are written to a file path", setting=cp)
    kr = val("/proc/sys/kernel/kptr_restrict")
    if kr == "0":
        em.finding("low", "kernel-kptr", "kernel addresses visible to users", setting="kernel.kptr_restrict=0")
    mounts = read_text("/proc/mounts") or ""
    proc_line = [l for l in mounts.splitlines() if l.split()[1:2] == ["/proc"]]
    if proc_line and "hidepid" not in proc_line[0]:
        em.finding("low", "proc-not-hidden", "every user can list all processes and their command lines",
                   recommend="mount /proc with hidepid=invisible (or 2)")


def find_dumps(em, a):
    dirs = a.dump_dirs or ["/tmp", "/var/tmp", "/opt", "/srv", "/home", "/root", "/var/lib", "/var/crash", "/app", "/data"]
    deadline = ihlib.time.time() + a.budget
    for top in dirs:
        if not os.path.isdir(top):
            continue
        for dp, fns in ihlib.bounded_walk(top, SKIP_DIRS, max_depth=6, deadline=deadline):
            for fn in fns:
                if DUMP_NAMES.search(fn):
                    p = os.path.join(dp, fn)
                    try:
                        st = os.stat(p)
                    except OSError:
                        continue
                    if not stat.S_ISREG(st.st_mode):
                        continue
                    em.finding("high" if fn.endswith(".hprof") or fn.startswith("core") else "medium", "dump-file",
                               "memory dump on disk (holds decrypted secrets; delete and rotate)", file=p,
                               mb=round(st.st_size / 1048576.0, 1), owner_uid=st.st_uid,
                               world_readable=bool(st.st_mode & stat.S_IROTH),
                               modified_utc=ihlib.iso(ihlib.datetime.fromtimestamp(st.st_mtime, ihlib.timezone.utc)))


if __name__ == "__main__":
    main()
