#!/usr/bin/env bash
# Tests the single-file build and the ai-intrusion-hunt command. Throwaway Linux box (VM or WSL) only, as root.
set -uo pipefail
[ "$(id -u)" = 0 ] || { echo "run as root"; exit 1; }
HERE=$(cd "$(dirname "$0")/.." && pwd)
T=/tmp/aihcli; rm -rf "$T"; mkdir -p "$T"
trap 'rm -rf "$T"' EXIT
bash "$HERE/tools/build.sh" >/dev/null || { echo "FAIL build"; exit 1; }
APP="$HERE/dist/ai-intrusion-hunt.pyz"
pass=0; fail=0
ok() { pass=$((pass+1)); echo "PASS $1"; }
no() { fail=$((fail+1)); echo "FAIL $1"; }

(cd "$HERE/dist" && sha256sum -c --quiet ai-intrusion-hunt.pyz.sha256) && ok "checksum file matches" || no "checksum file"
V=$(python3 -c "import sys; sys.path.insert(0, '$HERE'); import ihlib; print(ihlib.VERSION)")
[ "$("$APP" --version)" = "ai-intrusion-hunt $V" ] && ok "--version" || no "--version"
"$APP" --help | grep -q "scan" && ok "--help lists commands" || no "--help"

# fixtures: one unknown password login and a planted secret in AI memory
echo "2025-03-14T13:21:01+09:00 web1 sshd[101]: Accepted password for opsadmin from 198.18.1.20 port 5111 ssh2" > "$T/auth.log"
mkdir -p "$T/proj"; printf 'api key: %s\n' "sk-ant-FAKE0000test0000FAKE0000test0000" > "$T/proj/CLAUDE.md"
"$APP" scan --quiet --auth-log "$T/auth.log" --days 3650 --state "$T/state" --no-suid --path "$T/proj" --dump-dirs "$T" \
  --budget 60 --out-dir "$T/out" --lang ko > "$T/scan.txt"; rc=$?
[ "$rc" = 2 ] && ok "scan exit code 2 on high findings" || no "scan exit code ($rc)"
[ "$(wc -l < "$T/scan.txt")" = 1 ] && grep -q "^ACTION NEEDED" "$T/scan.txt" && ok "quiet prints one verdict line" || no "quiet output: $(cat "$T/scan.txt")"
H=$(ls "$T"/out/*.html 2>/dev/null | head -1); J=$(ls "$T"/out/*.jsonl 2>/dev/null | head -1)
[ -s "$H" ] && [ -s "$J" ] && ok "html and jsonl written" || no "outputs missing"
[ "$(stat -c %a "$T/out")" = 700 ] && [ "$(stat -c %a "$H")" = 600 ] && [ "$(stat -c %a "$J")" = 600 ] && ok "private permissions (700/600)" || no "permissions"
grep -q "조치 필요" "$H" && grep -q "login-unknown-source" "$H" && grep -q "ai-memory-secret" "$H" && ok "Korean report with findings" || no "report content"
grep -q "sk-ant-FAKE" "$H" "$J" && no "secret leaked into report" || ok "no secret value in report or results"
grep -q "<script" "$H" && no "script tag in report" || ok "report has no script"

# escaping: attacker-controlled strings must not become markup
cat > "$T/evil.jsonl" <<'J'
{"ts_utc":"2025-03-14T00:00:00Z","host":"<img src=x onerror=alert(1)>","tool":"hunt","kind":"meta","severity":"info","check":"run","title":"hunt run started","detail":{"host_tz":"UTC","euid":0}}
{"ts_utc":"2025-03-14T00:00:01Z","host":"h1","tool":"hunt","kind":"finding","severity":"high","check":"proc-tmp-exec","title":"<script>alert(1)</script>","detail":{"cmd":"\"><svg onload=alert(1)>"}}
J
"$APP" report "$T/evil.jsonl" --html "$T/evil.html" --quiet > /dev/null; rc=$?
[ "$rc" = 2 ] && ok "report exit code" || no "report exit code ($rc)"
if grep -q -E "<script>alert|<img src=x|<svg onload" "$T/evil.html"; then no "unescaped markup in report"; else ok "attacker strings are escaped"; fi

# --cli: findings in the terminal, HTML still written, terminal escapes neutralised
"$APP" scan --cli --color never --auth-log "$T/auth.log" --days 3650 --state "$T/state3" --no-suid --path "$T/proj" \
  --dump-dirs "$T" --budget 60 --out-dir "$T/cliout" > "$T/cli.txt" 2>/dev/null; rc=$?
[ "$rc" = 2 ] && grep -q "^\[HIGH\] " "$T/cli.txt" && grep -q "What to do:" "$T/cli.txt" && grep -q "^ACTION NEEDED" "$T/cli.txt" \
  && ls "$T"/cliout/*.html >/dev/null 2>&1 && ok "--cli prints findings and keeps the HTML report" || no "--cli scan ($rc)"
grep -q "sk-ant-FAKE" "$T/cli.txt" && no "secret leaked into --cli output" || ok "no secret value in --cli output"
printf '%s\n' '{"ts_utc":"2025-03-14T00:00:01Z","host":"h1","tool":"hunt","kind":"finding","severity":"high","check":"proc-tmp-exec","title":"x\u001b]0;pwn\u0007\u001b[2J\u009b31m\u202egnp.exe","detail":{"cmd":"a\rb\u001b[1A"}}' > "$T/esc.jsonl"
"$APP" report "$T/esc.jsonl" --html "$T/esc.html" --cli --color always > "$T/esc.txt"; rc=$?
if [ "$rc" = 2 ] && [ -s "$T/esc.html" ] && python3 -c "import sys; s = open(sys.argv[1], encoding='utf-8').read().replace('\x1b[0m', '').replace('\x1b[1;31m', '').replace('\x1b[2m', '').replace('\x1b[1m', ''); sys.exit(any(c in s for c in '\x1b\r\x07\x9b‮'))" "$T/esc.txt" && grep -q '\\x1b\[2J' "$T/esc.txt"; then
  ok "--cli neutralises terminal escapes from results"; else no "--cli escapes ($rc)"; fi
"$APP" report "$T/esc.jsonl" --html "$T/x.html" --cli --quiet >/dev/null 2>"$T/err.txt"
grep -q "cannot be used together" "$T/err.txt" && ok "--cli with --quiet is refused" || no "--cli --quiet"

# medium only -> exit 1
printf '%s\n' '{"ts_utc":"2025-03-14T00:00:00Z","host":"h3","tool":"hunt","kind":"finding","severity":"medium","check":"sudo-nopasswd","title":"t","detail":{}}' > "$T/med.jsonl"
"$APP" report "$T/med.jsonl" --html "$T/med.html" --quiet > /dev/null; rc=$?
[ "$rc" = 1 ] && ok "exit 1 on medium findings" || no "medium exit ($rc)"

# clean results -> exit 0
printf '%s\n' '{"ts_utc":"2025-03-14T00:00:00Z","host":"h2","tool":"hunt","kind":"meta","severity":"info","check":"run","title":"hunt run started","detail":{"host_tz":"UTC","euid":0}}' > "$T/clean.jsonl"
"$APP" report "$T/clean.jsonl" --html "$T/clean.html" --quiet > /dev/null; rc=$?
[ "$rc" = 0 ] && ok "exit 0 when nothing medium or high" || no "clean exit ($rc)"

# fleet: three hosts, same source -> cross-host findings, md and csv
for h in web1 web2 web3; do sed "s/\"host\": \"[^\"]*\"/\"host\": \"$h\"/" "$J" > "$T/f_$h.jsonl"; done
mkdir -p "$T/fleetin"; mv "$T"/f_*.jsonl "$T/fleetin/"
"$APP" fleet "$T/fleetin" --html "$T/fleet.html" --quiet > /dev/null
[ -s "$T/fleet.html" ] && [ -s "$T/fleet.md" ] && [ -s "$T/fleet.csv" ] && grep -q "spread-from-source" "$T/fleet.md" && ok "fleet writes html, md, csv with cross-host finding" || no "fleet outputs"

# baseline prints the fingerprint to keep off the host
"$APP" baseline init --state "$T/bstate" --out-dir "$T/bout" --no-suid > "$T/b.txt" 2>&1
grep -q "^SHA-256: [0-9a-f]\{64\}$" "$T/b.txt" && ok "baseline init prints SHA-256" || no "baseline: $(head -3 "$T/b.txt")"

# every fix rule is reachable (a general prefix listed earlier would hide a specific one)
python3 - "$HERE" <<'PY' && ok "fix advice rules are all reachable" || no "a fix rule is hidden by an earlier, shorter prefix"
import sys; sys.path.insert(0, sys.argv[1]); import report
bad = [(a, b) for i, (b, _, _) in enumerate(report.FIX) for (a, _, _) in report.FIX[:i] if b.startswith(a)]
sys.exit(1 if bad else 0)
PY

# the original scripts still work on their own
python3 "$HERE/hunt.py" --auth-log "$T/auth.log" --days 3650 --state "$T/state2" --no-suid --out "$T/legacy.jsonl" 2>/dev/null && grep -q login-unknown-source "$T/legacy.jsonl" && ok "hunt.py still runs standalone" || no "hunt.py standalone"
echo "SUMMARY pass=$pass fail=$fail"
[ "$fail" = 0 ]
