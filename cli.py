"""ai-intrusion-hunt: find unnoticed intrusion and AI-assisted attack traces on a Linux server.

Commands:
  scan       check this host (logins, processes, network, accounts, keys, persistence, history,
             AI memory, process memory) and write JSON lines plus an HTML report
  baseline   save (init) or accept (update) the current state, so later scans show only what changed
  report     build the HTML report (and optionally Markdown and a CSV timeline) from result files
  fleet      same as report, for result files from many hosts, with cross-host analysis
  version    print the version

Read-only: nothing on the host changes except the baseline, nothing is sent over the network,
and secrets are shown only as fingerprints.

Exit codes for scan, report and fleet: 2 = high findings, 1 = medium findings, 0 = neither.

Add --cli to scan, report or fleet to also print the findings in the terminal; the HTML report is
still written.
"""
import argparse
import contextlib
import io
import json
import os
import re
import socket
import sys

import aggregate
import hunt
import ihlib
import meminspect
import report

PROG = "ai-intrusion-hunt"
EXIT = {"high": 2, "medium": 1, "ok": 0}


def _host_tag():
    return re.sub(r"[^A-Za-z0-9._-]", "_", socket.gethostname()) or "host"


def _stamp():
    return ihlib.utc_now().strftime("%Y%m%dT%H%M%SZ")


def _write_private(path, text):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(text)


def _quiet_ctx(quiet):
    return contextlib.redirect_stderr(io.StringIO()) if quiet else contextlib.ExitStack()


def _use_color(mode):
    if mode == "always":
        return True
    if mode == "never" or os.environ.get("NO_COLOR"):
        return False
    return sys.stdout.isatty() and os.environ.get("TERM") != "dumb"


def _print_text(s):
    try:
        print(s)
    except UnicodeEncodeError:
        enc = sys.stdout.encoding or "ascii"
        print(s.encode(enc, "backslashreplace").decode(enc))


def _render(files, allowlist, lang, html_path, md_path=None, timeline_path=None, min_hosts=3, window_min=120,
            cli=None):
    recs, hosts_meta = aggregate.load(files)
    allow = ihlib.Allowlist(allowlist)
    findings, fleet = aggregate.analyze(recs, allow, min_hosts, window_min)
    page, verdict = report.build(recs, hosts_meta, findings, fleet, lang)
    if html_path:
        _write_private(html_path, page)
    if cli:
        body, _ = report.text(recs, hosts_meta, findings, fleet, lang, _use_color(cli.color), cli.details)
        _print_text(body + "\n")
    if md_path or timeline_path:
        argv = list(files) + ["--min-hosts", str(min_hosts), "--window-min", str(window_min),
                              "--report", md_path or os.devnull, "--timeline", timeline_path or os.devnull]
        if allowlist:
            argv += ["--allowlist", allowlist]
        with contextlib.redirect_stderr(io.StringIO()):
            aggregate.main(argv)
    counts = {s: sum(1 for r in findings if r.get("severity") == s) for s in ("high", "medium", "low")}
    for f in fleet:
        counts[f[0]] = counts.get(f[0], 0) + 1
    return verdict, counts


def _summary(verdict, counts, paths):
    label = {"high": "ACTION NEEDED", "medium": "REVIEW", "ok": "NO HIGH OR MEDIUM FINDINGS"}[verdict]
    line = "%s: high %d, medium %d, low %d" % (label, counts.get("high", 0), counts.get("medium", 0), counts.get("low", 0))
    print(line)
    for p in paths:
        if p:
            print("  " + p)


def cmd_scan(a):
    if a.days < 1 or a.budget < 1:
        sys.exit("--days and --budget must be positive")
    os.makedirs(a.out_dir, mode=0o700, exist_ok=True)
    base = os.path.join(a.out_dir, "%s-%s" % (_host_tag(), _stamp()))
    jsonl = base + ".jsonl"
    old = os.umask(0o077)
    try:
        hargs = ["--out", jsonl, "--days", str(a.days), "--state", a.state]
        if a.allowlist:
            hargs += ["--allowlist", a.allowlist]
        if a.baseline_sha256:
            hargs += ["--baseline-sha256", a.baseline_sha256]
        if a.no_suid:
            hargs.append("--no-suid")
        for f in a.auth_log or []:
            hargs += ["--auth-log", f]
        margs = ["all", "--out", jsonl, "--budget", str(a.budget)]
        for p in a.path or []:
            margs += ["--path", p]
        for p in a.dump_dirs or []:
            margs += ["--dump-dirs", p]
        with _quiet_ctx(a.quiet):
            hunt.main(hargs)
            if not a.no_memory:
                meminspect.main(margs)
        html_path = base + ".html" if "html" in a.format else None
        verdict, counts = _render([jsonl], a.allowlist, a.lang, html_path, cli=a if a.cli else None)
    finally:
        os.umask(old)
    if "json" not in a.format:
        os.remove(jsonl)
        jsonl = None
    _summary(verdict, counts, [] if a.quiet else [html_path, jsonl])
    return EXIT[verdict]


def cmd_baseline(a):
    os.makedirs(a.out_dir, mode=0o700, exist_ok=True)
    jsonl = os.path.join(a.out_dir, "%s-%s-baseline.jsonl" % (_host_tag(), _stamp()))
    hargs = ["--out", jsonl, "--state", a.state, "--%s-baseline" % a.action]
    if a.allowlist:
        hargs += ["--allowlist", a.allowlist]
    if a.no_suid:
        hargs.append("--no-suid")
    old = os.umask(0o077)
    try:
        with _quiet_ctx(True):
            hunt.main(hargs)
    finally:
        os.umask(old)
    sha = None
    for line in open(jsonl, encoding="utf-8"):
        r = json.loads(line)
        if r.get("title") == "baseline saved":
            sha = r["detail"].get("sha256")
    if not sha:
        sys.exit("baseline was not saved; see %s" % jsonl)
    print("baseline saved in %s" % a.state)
    print("SHA-256: %s" % sha)
    print("Keep this value off the host and pass it to later scans: --baseline-sha256 %s" % sha)
    return 0


def cmd_report(a, fleet=False):
    files = []
    for f in a.files:
        if os.path.isdir(f):
            files += sorted(os.path.join(f, x) for x in os.listdir(f) if x.endswith(".jsonl"))
        else:
            files.append(f)
    if not files:
        sys.exit("no result files (.jsonl) found")
    md = a.md if not fleet else (a.md or os.path.splitext(a.html)[0] + ".md")
    tl = a.timeline if not fleet else (a.timeline or os.path.splitext(a.html)[0] + ".csv")
    verdict, counts = _render(files, a.allowlist, a.lang, a.html, md, tl, a.min_hosts, a.window_min,
                              cli=a if a.cli else None)
    _summary(verdict, counts, [] if a.quiet else [a.html, md, tl])
    return EXIT[verdict]


def _add_cli_opts(p):
    p.add_argument("--cli", action="store_true",
                   help="also print the findings, what to do and skipped checks in the terminal (HTML is still written)")
    p.add_argument("--details", action="store_true", help="with --cli: show details for low findings too")
    p.add_argument("--color", choices=("auto", "always", "never"), default="auto",
                   help="with --cli: colour output (default auto: only on a terminal, off when NO_COLOR is set)")


def build_parser():
    ap = argparse.ArgumentParser(prog=PROG, description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--version", action="version", version="%s %s" % (PROG, ihlib.VERSION))
    sub = ap.add_subparsers(dest="cmd", metavar="command")

    s = sub.add_parser("scan", help="check this host and write results plus an HTML report")
    s.add_argument("--allowlist", help="allowlist file (see allowlist.example.conf)")
    s.add_argument("--days", type=int, default=30, help="how far back to read logs and file times (default 30)")
    s.add_argument("--out-dir", default="aih-results", help="where results are written, mode 700 (default ./aih-results)")
    s.add_argument("--format", default="html,json", help="html, json or both (default html,json)")
    s.add_argument("--lang", choices=("en", "ko"), default="en", help="report language (default en)")
    s.add_argument("--quiet", action="store_true", help="print only the one-line verdict")
    s.add_argument("--no-memory", action="store_true", help="skip AI memory and process memory checks")
    s.add_argument("--no-suid", action="store_true", help="skip the SUID file walk")
    s.add_argument("--state", default="/var/lib/ai-intrusion-hunt", help="baseline directory")
    s.add_argument("--baseline-sha256", help="expected SHA-256 of the baseline (kept off the host)")
    s.add_argument("--budget", type=int, default=300, help="seconds allowed for each directory walk (default 300)")
    s.add_argument("--path", action="append", help="extra directory to scan for AI memory")
    s.add_argument("--dump-dirs", action="append", help="directories to search for heap/core dumps")
    s.add_argument("--auth-log", action="append", help=argparse.SUPPRESS)
    _add_cli_opts(s)

    b = sub.add_parser("baseline", help="save or accept the current state as normal")
    b.add_argument("action", choices=("init", "update"), help="init: first baseline on a host checked by hand; update: accept approved changes")
    b.add_argument("--allowlist")
    b.add_argument("--state", default="/var/lib/ai-intrusion-hunt")
    b.add_argument("--out-dir", default="aih-results")
    b.add_argument("--no-suid", action="store_true")

    for name, help_ in (("report", "build the HTML report from result files"),
                        ("fleet", "report across many hosts, with Markdown and a CSV timeline")):
        r = sub.add_parser(name, help=help_)
        r.add_argument("files", nargs="+", help="result files (.jsonl) or folders that contain them")
        r.add_argument("--html", default="report.html" if name == "report" else "fleet-report.html")
        r.add_argument("--md", help="also write a Markdown report")
        r.add_argument("--timeline", help="also write a CSV timeline")
        r.add_argument("--lang", choices=("en", "ko"), default="en")
        r.add_argument("--allowlist")
        r.add_argument("--min-hosts", type=int, default=3)
        r.add_argument("--window-min", type=int, default=120)
        r.add_argument("--quiet", action="store_true")
        _add_cli_opts(r)

    sub.add_parser("version", help="print the version")
    return ap


def main(argv=None):
    ap = build_parser()
    a = ap.parse_args(argv)
    if getattr(a, "cli", False) and a.quiet:
        ap.error("--cli and --quiet cannot be used together")
    if a.cmd == "scan":
        a.format = {x.strip() for x in a.format.split(",") if x.strip()}
        if not a.format or not a.format <= {"html", "json"}:
            ap.error("--format takes html, json or html,json")
        return cmd_scan(a)
    if a.cmd == "baseline":
        return cmd_baseline(a)
    if a.cmd in ("report", "fleet"):
        return cmd_report(a, fleet=a.cmd == "fleet")
    if a.cmd == "version":
        print("%s %s" % (PROG, ihlib.VERSION))
        return 0
    ap.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
