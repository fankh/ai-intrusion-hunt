#!/usr/bin/env python3
"""Fleet view: reads the JSON lines files from hunt.py / meminspect.py on many hosts and finds what no single
host can see: one key or one source reaching many hosts, one account used from many places, and the same
secret stored on several hosts. Writes a short Markdown report and a UTC timeline (CSV).

Usage:
  python3 aggregate.py results/*.jsonl --allowlist allowlist.conf --report report.md --timeline timeline.csv
  python3 aggregate.py results/*.jsonl --min-hosts 3 --window-min 120
"""
import argparse
import csv
import json
import os
import sys
from collections import defaultdict
from datetime import datetime, timedelta

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ihlib import Allowlist  # noqa: E402

SEV_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}


def ts(s):
    return datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ")


def load(files):
    """Read JSON-lines result files; return (records, {host: run metadata})."""
    recs, hosts_meta = [], {}
    for f in files:
        for line in open(f, encoding="utf-8", errors="replace"):
            line = line.strip()
            if not line:
                continue
            try:
                r = json.loads(line)
            except ValueError:
                continue
            if not isinstance(r, dict):
                continue
            recs.append(r)
            if r.get("kind") == "meta" and r.get("title") == "hunt run started":
                hosts_meta[r.get("host")] = r.get("detail", {})
    return recs, hosts_meta


def analyze(recs, allow, min_hosts=3, window_min=120):
    """Return (host findings, fleet findings). Fleet findings are (severity, check, title, detail) tuples."""
    logins = [r for r in recs if r.get("check") == "ssh-login"]
    keys = [r for r in recs if r.get("check") == "ssh-key"]
    findings = [r for r in recs if r.get("kind") == "finding"]
    fleet = []

    # 1. one source IP logging in to many hosts within a window (lateral movement)
    by_src = defaultdict(list)
    for r in logins:
        by_src[r["detail"]["src"]].append(r)
    for src, rs in by_src.items():
        rs.sort(key=lambda r: r["ts_utc"])
        best = _window_hosts(rs, window_min)
        if len(best[0]) >= min_hosts:
            fleet.append(("low" if allow.login_ok(src) else "high", "spread-from-source", "one source logged in to %d hosts within %d min" % (len(best[0]), window_min),
                          {"src": src, "src_allowed": allow.login_ok(src), "hosts": sorted(best[0]),
                           "first_utc": best[1], "last_utc": best[2], "accounts": sorted({r["detail"]["user"] for r in rs})}))

    # 2. one SSH key used to log in to many hosts
    by_key = defaultdict(list)
    for r in logins:
        if r["detail"].get("key_fp"):
            by_key[r["detail"]["key_fp"]].append(r)
    for fp, rs in by_key.items():
        hosts = sorted({r["host"] for r in rs})
        if len(hosts) >= min_hosts:
            rs.sort(key=lambda r: r["ts_utc"])
            inside = all(allow.login_ok(r["detail"]["src"]) for r in rs)
            fleet.append(("low" if inside else "high", "spread-by-key", "one SSH key logged in to %d hosts" % len(hosts),
                          {"key_fp": fp, "hosts": hosts, "accounts": sorted({r["detail"]["user"] for r in rs}),
                           "sources": sorted({r["detail"]["src"] for r in rs})[:20], "first_utc": rs[0]["ts_utc"],
                           "last_utc": rs[-1]["ts_utc"]}))

    # 3. the same key authorised on many hosts (blast radius if it leaks)
    key_hosts = defaultdict(set)
    key_users = defaultdict(set)
    for r in keys:
        key_hosts[r["detail"]["key_fp"]].add(r["host"])
        key_users[r["detail"]["key_fp"]].add(r["detail"]["user"])
    for fp, hs in sorted(key_hosts.items(), key=lambda x: -len(x[1])):
        if len(hs) >= min_hosts:
            fleet.append(("medium", "key-reach", "one key opens %d hosts (one leak = all of them)" % len(hs),
                          {"key_fp": fp, "hosts": sorted(hs), "accounts": sorted(key_users[fp])}))

    # 4. one account used from many sources across the fleet
    acct_src = defaultdict(set)
    for r in logins:
        acct_src[r["detail"]["user"]].add(r["detail"]["src"])
    for user, srcs in acct_src.items():
        outside = sorted(s for s in srcs if not allow.login_ok(s))
        if len(srcs) > 5 and user not in allow.accounts:
            fleet.append(("high" if outside else "medium", "account-many-sources",
                          "account used from %d sources across the fleet" % len(srcs),
                          {"user": user, "sources_outside_allowlist": outside[:30], "total_sources": len(srcs)}))

    # 5. the same secret stored on several hosts
    sec_hosts = defaultdict(set)
    for r in findings:
        d = r.get("detail", {})
        for fp in d.get("fingerprints", []) or []:
            sec_hosts[fp].add(r["host"])
        for v in d.get("variables", []) or []:
            sec_hosts[v["fp"]].add(r["host"])
    for fp, hs in sec_hosts.items():
        if len(hs) >= 2:
            fleet.append(("medium", "secret-reused", "the same secret is stored on %d hosts" % len(hs),
                          {"secret_fp": fp, "hosts": sorted(hs)}))
    return findings, fleet


def write_timeline(recs, path):
    """All findings and events, oldest first, times in UTC."""
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["ts_utc", "host", "severity", "check", "title", "detail"])
        for r in sorted((r for r in recs if r.get("kind") in ("finding", "event")), key=lambda r: r["ts_utc"]):
            w.writerow([r["ts_utc"], r["host"], r["severity"], r["check"], r["title"],
                        json.dumps(r.get("detail", {}), ensure_ascii=False, sort_keys=True)])



def main(argv=None):
    ap = argparse.ArgumentParser(prog="aggregate", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("files", nargs="+")
    ap.add_argument("--allowlist")
    ap.add_argument("--min-hosts", type=int, default=3, help="hosts one key/source must reach to be flagged (default 3)")
    ap.add_argument("--window-min", type=int, default=120, help="time window for spread detection, minutes (default 120)")
    ap.add_argument("--report", default="report.md")
    ap.add_argument("--timeline", default="timeline.csv")
    a = ap.parse_args(argv)
    allow = Allowlist(a.allowlist)
    recs, hosts_meta = load(a.files)
    findings, fleet = analyze(recs, allow, a.min_hosts, a.window_min)
    write_timeline(recs, a.timeline)

    # report
    L = ["# AI intrusion hunt: fleet report", "",
         "- **Hosts:** %d" % len(hosts_meta),
         "- **Findings on hosts:** " + ", ".join("%s %d" % (s, sum(1 for r in findings if r["severity"] == s))
                                                 for s in ("high", "medium", "low")),
         "- **Fleet findings:** %d" % len(fleet),
         "- **Times:** all in UTC. Host time zones: " + ", ".join(sorted({"%s=%s" % (h, m.get("host_tz")) for h, m in hosts_meta.items()})),
         "", "## Fleet findings", ""]
    for sev, check, title, d in sorted(fleet, key=lambda x: SEV_ORDER[x[0]]):
        L.append("- **[%s] %s:** %s — `%s`" % (sev, check, title, json.dumps(d, ensure_ascii=False)[:600]))
    if not fleet:
        L.append("- none")
    L += ["", "## High findings per host", ""]
    highs = sorted((r for r in findings if r["severity"] == "high"), key=lambda r: (r["host"], r["check"]))
    for r in highs:
        L.append("- **%s** `%s`: %s — `%s`" % (r["host"], r["check"], r["title"], json.dumps(r["detail"], ensure_ascii=False)[:300]))
    if not highs:
        L.append("- none")
    L += ["", "## Hosts that skipped checks", ""]
    skipped = defaultdict(list)
    for r in recs:
        if r.get("title") == "check skipped":
            skipped[r["host"]].append(r["check"])
    for h, cs in sorted(skipped.items()):
        L.append("- **%s:** %s" % (h, ", ".join(sorted(set(cs)))))
    if not skipped:
        L.append("- none")
    open(a.report, "w", encoding="utf-8").write("\n".join(L) + "\n")
    sys.stderr.write("hosts %d, fleet findings %d, report %s, timeline %s\n" % (len(hosts_meta), len(fleet), a.report, a.timeline))


def _window_hosts(rs, window_min):
    """Largest set of hosts reached by consecutive logins within window_min. Returns (hosts, first, last)."""
    best = (set(), None, None)
    j = 0
    for i in range(len(rs)):
        while ts(rs[i]["ts_utc"]) - ts(rs[j]["ts_utc"]) > timedelta(minutes=window_min):
            j += 1
        hs = {r["host"] for r in rs[j:i + 1]}
        if len(hs) > len(best[0]):
            best = (hs, rs[j]["ts_utc"], rs[i]["ts_utc"])
    return best


if __name__ == "__main__":
    main()
