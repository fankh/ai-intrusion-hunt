#!/usr/bin/env bash
# Times a full default run (all paths, SUID walk, no --path) and prints only finding counts per check.
cd "$(dirname "$0")/.."
S=$(mktemp -d)
/usr/bin/time -f "hunt %es" python3 hunt.py --state "$S" --out "$S/h.jsonl" 2>&1 | tail -3
/usr/bin/time -f "meminspect %es" python3 meminspect.py all --out "$S/m.jsonl" 2>&1 | tail -3
python3 - "$S/h.jsonl" "$S/m.jsonl" <<'PY'
import json, collections, sys
c = collections.Counter()
for f in sys.argv[1:]:
    for l in open(f):
        r = json.loads(l)
        if r["kind"] == "finding":
            c[(r["severity"], r["check"])] += 1
        if r["title"] == "check failed":
            print("CHECK FAILED", r["check"], r["detail"])
        if r["title"] == "check skipped":
            print("skipped", r["check"], r["detail"].get("reason", "")[:90])
for k, v in sorted(c.items()):
    print(k[0], k[1], v)
PY
rm -rf "$S"
