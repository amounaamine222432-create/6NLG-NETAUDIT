#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
PY="${NETAUDIT_PYTHON:-$HOME/projet-6nlg/6NLG_NETAUDIT_FINAL/.venv/bin/python}"
[[ -x "$PY" ]] || PY=python3
"$PY" -c 'import pydantic; assert int(pydantic.__version__.split(".")[0])>=2, "Pydantic 2 requis"'
sha256sum -c SHA256SUMS >/dev/null
OUT=$(mktemp -d "$PWD/mv06d_wsl_XXXXXX")
"$PY" -m unittest -v test_mv03 test_mv04 test_mv04plus test_mv04pp test_mv04final test_mv04final2 test_mv04final3 test_mv05ab test_mv05cd 2>&1 | tee "$OUT/tests_historical.log"
"$PY" -m unittest -v test_mv06a 2>&1 | tee "$OUT/tests_mv06a.log"
"$PY" mv05cd.py --out "$OUT/replay_cd" > "$OUT/replay_cd_summary.log"
"$PY" verify_mv05cd.py --out "$OUT/replay_cd" | tee "$OUT/verification_cd.log"
"$PY" mv06a.py --out "$OUT/replay_a" 
"$PY" verify_mv06a.py --out "$OUT/replay_a" | tee "$OUT/verification_mv06a.log"
"$PY" -m unittest -v test_mv06b 2>&1 | tee "$OUT/tests_mv06b.log"
"$PY" mv06b.py --out "$OUT/replay_b"
"$PY" verify_mv06b.py --out "$OUT/replay_b" | tee "$OUT/verification_mv06b.log"
"$PY" -m unittest -v test_mv06c 2>&1 | tee "$OUT/tests_mv06c.log"
"$PY" mv06c.py --out "$OUT/replay_c"
"$PY" verify_mv06c.py --out "$OUT/replay_c" | tee "$OUT/verification_mv06c.log"
"$PY" -m unittest -v test_mv06d 2>&1 | tee "$OUT/tests_mv06d.log"
"$PY" mv06d.py --out "$OUT"
"$PY" verify_mv06d.py --out "$OUT" | tee "$OUT/verification_mv06d.log"
DEST="${NETAUDIT_RESULTS_DIR:-/mnt/c/Users/LENOVO/Downloads}"
[[ -d "$DEST" ]] || DEST="$PWD"
ARCH="$DEST/NETAUDIT_MV06_D_RESULTATS_$(date +%Y%m%d_%H%M%S)_$(basename "$OUT").tar.gz"
tar -czf "$ARCH" -C "$(dirname "$OUT")" "$(basename "$OUT")"
echo 'MV06_D_TESTS_PASS'
echo "$ARCH"
