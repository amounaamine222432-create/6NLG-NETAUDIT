#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
PY="${NETAUDIT_PYTHON:-$HOME/projet-6nlg/6NLG_NETAUDIT_FINAL/.venv/bin/python}"
[[ -x "$PY" ]] || PY=python3
sha256sum -c SHA256SUMS >/dev/null
OUT=$(mktemp -d "$PWD/mv04_wsl_XXXXXX")
"$PY" -m unittest -v test_mv03 test_mv04 2>&1 | tee "$OUT/tests.log"
"$PY" mv04.py --out "$OUT"
if command -v go >/dev/null; then
  go run replay.go | tee "$OUT/regex.log"
  cp results/replay.json "$OUT/regex_candidates.json"
fi
DEST=/mnt/c/Users/LENOVO/Downloads
[[ -d "$DEST" ]] || DEST="$PWD"
ARCH="$DEST/NETAUDIT_MV04_RESULTATS_$(date +%Y%m%d_%H%M%S).tar.gz"
tar -czf "$ARCH" -C "$(dirname "$OUT")" "$(basename "$OUT")"
echo "MV04_STRUCTURED_CANDIDATE_TESTS_PASS (partial implementation)"
echo "$ARCH"
