#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
PY="${NETAUDIT_PYTHON:-$HOME/projet-6nlg/6NLG_NETAUDIT_FINAL/.venv/bin/python}"
[[ -x "$PY" ]] || PY=python3
export NETAUDIT_PYTHON="$PY"
sha256sum -c SHA256SUMS_MV07 >/dev/null
OUT=$(mktemp -d "$PWD/mv07_wsl_XXXXXX")
export NETAUDIT_RESULTS_DIR="$OUT"
bash run_mv06d.sh | tee "$OUT/historical.log"
ARCH=$(find "$OUT" -maxdepth 1 -name 'NETAUDIT_MV06_D_RESULTATS_*.tar.gz' -print -quit)
[[ -n "$ARCH" ]]
"$PY" mv07.py --out "$OUT/qualification" --wsl "$ARCH" | tee "$OUT/qualification.log"
DEST=/mnt/c/Users/LENOVO/Downloads
[[ -d "$DEST" ]] || DEST="$PWD"
FINAL="$DEST/NETAUDIT_MV07_RESULTATS_$(date +%Y%m%d_%H%M%S)_$(basename "$OUT").tar.gz"
tar -czf "$FINAL" -C "$(dirname "$OUT")" "$(basename "$OUT")"
echo 'MV07_JUNIPER_FORTINET_PASS_CISCO_PENDING'
echo "$FINAL"
