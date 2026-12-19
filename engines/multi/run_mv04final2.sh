#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
PY="${NETAUDIT_PYTHON:-$HOME/projet-6nlg/6NLG_NETAUDIT_FINAL/.venv/bin/python}"
[[ -x "$PY" ]] || PY=python3
sha256sum -c SHA256SUMS >/dev/null
OUT=$(mktemp -d "$PWD/mv04final2_wsl_XXXXXX")
"$PY" -m unittest -v test_mv03 test_mv04 test_mv04plus test_mv04pp test_mv04final test_mv04final2 2>&1 | tee "$OUT/tests.log"
"$PY" mv04final2.py --out "$OUT"
DEST=/mnt/c/Users/LENOVO/Downloads
[[ -d "$DEST" ]] || DEST="$PWD"
ARCH="$DEST/NETAUDIT_MV04_FINAL2_RESULTATS_$(date +%Y%m%d_%H%M%S).tar.gz"
tar -czf "$ARCH" -C "$(dirname "$OUT")" "$(basename "$OUT")"
echo 'MV04_FINAL2_PARTIAL_TESTS_PASS (182 candidates, 4 diagnostics, 11 unimplemented)'
echo "$ARCH"
