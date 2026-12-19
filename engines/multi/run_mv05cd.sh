#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
PY="${NETAUDIT_PYTHON:-$HOME/projet-6nlg/6NLG_NETAUDIT_FINAL/.venv/bin/python}"
[[ -x "$PY" ]] || PY=python3
"$PY" -c 'import pydantic; assert int(pydantic.__version__.split(".")[0])>=2, "Pydantic 2 requis"'
sha256sum -c SHA256SUMS >/dev/null
OUT=$(mktemp -d "$PWD/mv05cd_wsl_XXXXXX")
"$PY" -m unittest -v test_mv03 test_mv04 test_mv04plus test_mv04pp test_mv04final test_mv04final2 test_mv04final3 test_mv05ab 2>&1 | tee "$OUT/tests_historical.log"
"$PY" -m unittest -v test_mv05cd 2>&1 | tee "$OUT/tests_cd.log"
"$PY" mv05cd.py --out "$OUT"
"$PY" verify_mv05cd.py --out "$OUT" | tee "$OUT/verification.log"
DEST="${NETAUDIT_RESULTS_DIR:-/mnt/c/Users/LENOVO/Downloads}"
[[ -d "$DEST" ]] || DEST="$PWD"
ARCH="$DEST/NETAUDIT_MV05_CD_RESULTATS_$(date +%Y%m%d_%H%M%S)_$(basename "$OUT").tar.gz"
tar -czf "$ARCH" -C "$(dirname "$OUT")" "$(basename "$OUT")"
echo 'MV05_CD_TESTS_PASS'
echo "$ARCH"
