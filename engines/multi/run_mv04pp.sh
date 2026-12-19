#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
PY="${NETAUDIT_PYTHON:-$HOME/projet-6nlg/6NLG_NETAUDIT_FINAL/.venv/bin/python}"
[[ -x "$PY" ]] || PY=python3
sha256sum -c SHA256SUMS >/dev/null
OUT=$(mktemp -d "$PWD/mv04pp_wsl_XXXXXX")
"$PY" -m unittest -v test_mv03 test_mv04 test_mv04plus test_mv04pp 2>&1 | tee "$OUT/tests.log"
"$PY" mv04pp.py --out "$OUT"
cp mapping_pp.csv "$OUT/"
DEST=/mnt/c/Users/LENOVO/Downloads
[[ -d "$DEST" ]] || DEST="$PWD"
ARCH="$DEST/NETAUDIT_MV04_PP_RESULTATS_$(date +%Y%m%d_%H%M%S).tar.gz"
tar -czf "$ARCH" -C "$(dirname "$OUT")" "$(basename "$OUT")"
echo 'MV04_PP_PARTIAL_TESTS_PASS (135 evaluator candidates + 11 diagnostic-only, 51 unimplemented)'
echo "$ARCH"
