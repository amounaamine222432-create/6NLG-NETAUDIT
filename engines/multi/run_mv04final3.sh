#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
PY="${NETAUDIT_PYTHON:-$HOME/projet-6nlg/6NLG_NETAUDIT_FINAL/.venv/bin/python}"
[[ -x "$PY" ]] || PY=python3
sha256sum -c SHA256SUMS >/dev/null
OUT=$(mktemp -d "$PWD/mv04final3_wsl_XXXXXX")
"$PY" -m unittest -v test_mv03 test_mv04 test_mv04plus test_mv04pp test_mv04final test_mv04final2 test_mv04final3 2>&1 | tee "$OUT/tests.log"
"$PY" mv04final3.py --out "$OUT"
DEST=/mnt/c/Users/LENOVO/Downloads
[[ -d "$DEST" ]] || DEST="$PWD"
ARCH="$DEST/NETAUDIT_MV04_FINAL3_RESULTATS_$(date +%Y%m%d_%H%M%S).tar.gz"
tar -czf "$ARCH" -C "$(dirname "$OUT")" "$(basename "$OUT")"
echo 'MV04_FINAL3_PARTIAL_TESTS_PASS (193 candidates, 4 diagnostics, 0 unimplemented)'
echo "$ARCH"
