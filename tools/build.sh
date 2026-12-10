#!/usr/bin/env bash
# Builds dist/ai-intrusion-hunt.pyz: one executable file (Python 3.6+, standard library only) and its SHA-256.
set -euo pipefail
HERE=$(cd "$(dirname "$0")/.." && pwd)
VER=$(python3 -c "import sys; sys.path.insert(0, '$HERE'); import ihlib; print(ihlib.VERSION)")
STAGE=$(mktemp -d); trap 'rm -rf "$STAGE"' EXIT
cp "$HERE"/{__main__,cli,ihlib,hunt,meminspect,aggregate,report}.py "$STAGE"/
mkdir -p "$HERE/dist"
OUT="$HERE/dist/ai-intrusion-hunt.pyz"
python3 -m zipapp "$STAGE" -o "$OUT" -p "/usr/bin/env python3"
chmod 755 "$OUT"
(cd "$HERE/dist" && sha256sum ai-intrusion-hunt.pyz > ai-intrusion-hunt.pyz.sha256)
echo "built $OUT ($VER, $(wc -c < "$OUT") bytes)"
cat "$HERE/dist/ai-intrusion-hunt.pyz.sha256"
