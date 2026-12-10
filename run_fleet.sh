#!/usr/bin/env bash
# Runs hunt.py and meminspect.py on every host in a list, collects the results, and builds the fleet report.
# Run it from an admin machine whose SSH access to the hosts is already set up (your own key or jump host).
#
# Security model:
# - The scripts are installed once into a root-owned directory, /usr/local/lib/ai-intrusion-hunt (files 0644, root),
#   and their SHA-256 is checked against this copy. Root never runs files owned by an SSH login account.
# - sudo is NOT assumed to be password-free (password-free sudo is a risk in itself). ssh -t is used, so sudo can ask for your
#   password. To run unattended, add a sudoers rule for exactly these two commands, e.g.:
#     youradmin ALL=(root) /usr/bin/python3 /usr/local/lib/ai-intrusion-hunt/hunt.py *, /usr/bin/python3 /usr/local/lib/ai-intrusion-hunt/meminspect.py *
# - The baseline stays on the host, but its SHA-256 is kept here in baselines/<host>.sha256 and checked on
#   every run, so a root attacker who edits it is reported (baseline-tampered).
#
# Usage:
#   ./run_fleet.sh install hosts.txt            # copy scripts to each host (asks for sudo password)
#   ./run_fleet.sh run hosts.txt [allowlist]    # hunt + memory scan, collect, report
#   ./run_fleet.sh init-baseline hosts.txt [allowlist]   # only after the hosts were checked by hand
# hosts.txt: one SSH destination per line (user@host or an ~/.ssh/config alias); '#' starts a comment.
set -euo pipefail
CMD=${1:?install|run|init-baseline}
HOSTS=${2:?hosts file}
ALLOW=${3:-}
HERE=$(cd "$(dirname "$0")" && pwd)
DEST=/usr/local/lib/ai-intrusion-hunt
FILES=(ihlib.py hunt.py meminspect.py)
mkdir -p "$HERE/baselines"
STAMP=$(date -u +%Y%m%dT%H%M%SZ)
OUT="$HERE/results/$STAMP"

hosts() { sed -e 's/#.*//' -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//' "$HOSTS" | grep -v '^$'; }
safe() { echo "${1//[^A-Za-z0-9._-]/_}"; }
local_sums() { (cd "$HERE" && sha256sum "${FILES[@]}" ${ALLOW:+"$ALLOW"} | awk '{print $1}' | tr '\n' ' '); }

case "$CMD" in
install)
  for H in $(hosts); do
    echo "== install $H"
    T=$(ssh -o ConnectTimeout=10 "$H" 'mktemp -d') || { echo "   cannot connect"; continue; }
    scp -q "${FILES[@]/#/$HERE/}" "$H:$T/"
    ssh -t "$H" "sudo install -d -o root -g root -m 755 $DEST && sudo install -o root -g root -m 644 $T/*.py $DEST/ && rm -rf $T"
    REMOTE=$(ssh "$H" "cd $DEST && sha256sum ${FILES[*]} | awk '{print \$1}' | tr '\n' ' '")
    WANT=$(cd "$HERE" && sha256sum "${FILES[@]}" | awk '{print $1}' | tr '\n' ' ')
    [ "$REMOTE" = "$WANT" ] && echo "   installed, checksums match" || echo "   CHECKSUM MISMATCH on $H"
  done ;;
run|init-baseline)
  mkdir -p "$OUT"
  for H in $(hosts); do
    S=$(safe "$H"); echo "== $CMD $H"
    REMOTE=$(ssh -o ConnectTimeout=10 "$H" "cd $DEST 2>/dev/null && sha256sum ${FILES[*]} | awk '{print \$1}' | tr '\n' ' '") || { echo "   cannot connect"; continue; }
    WANT=$(cd "$HERE" && sha256sum "${FILES[@]}" | awk '{print $1}' | tr '\n' ' ')
    [ "$REMOTE" = "$WANT" ] || { echo "   scripts missing or changed on host (run install first)"; continue; }
    T=$(ssh "$H" 'mktemp -d')
    AL=""
    if [ -n "$ALLOW" ]; then scp -q "$ALLOW" "$H:$T/allowlist.conf"; AL="--allowlist $T/allowlist.conf"; fi
    BS=""; [ -s "$HERE/baselines/$S.sha256" ] && BS="--baseline-sha256 $(cat "$HERE/baselines/$S.sha256")"
    EXTRA=""; [ "$CMD" = init-baseline ] && EXTRA="--init-baseline"
    ssh -t "$H" "sudo python3 $DEST/hunt.py $AL $BS $EXTRA --out $T/hunt.jsonl && sudo python3 $DEST/meminspect.py all --out $T/mem.jsonl; sudo chown \$(id -u) $T/*.jsonl" || echo "   run failed"
    scp -q "$H:$T/hunt.jsonl" "$OUT/$S.hunt.jsonl" || true
    scp -q "$H:$T/mem.jsonl" "$OUT/$S.mem.jsonl" || true
    ssh "$H" "rm -rf $T" || true
    # keep the baseline fingerprint off the host
    if [ "$CMD" = init-baseline ] && [ -f "$OUT/$S.hunt.jsonl" ]; then
      python3 -c 'import json,sys
for l in open(sys.argv[1]):
    r=json.loads(l)
    if r["title"]=="baseline saved": print(r["detail"]["sha256"])' "$OUT/$S.hunt.jsonl" > "$HERE/baselines/$S.sha256"
      [ -s "$HERE/baselines/$S.sha256" ] && echo "   baseline fingerprint stored in baselines/$S.sha256"
    fi
  done
  AL=(); [ -n "$ALLOW" ] && AL=(--allowlist "$ALLOW")
  python3 "$HERE/aggregate.py" "$OUT"/*.jsonl "${AL[@]}" --report "$OUT/report.md" --timeline "$OUT/timeline.csv"
  echo "results: $OUT" ;;
*) echo "unknown command $CMD"; exit 2 ;;
esac
