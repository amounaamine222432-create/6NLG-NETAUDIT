#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
BASE="$HOME/projet-6nlg"
JOINT="${NETAUDIT_JOINT_DIR:-$BASE/NETAUDIT_P6_C_JOINT_COMPLETE}"
PY="${NETAUDIT_CIS_PYTHON:-$BASE/6NLG_NETAUDIT_FINAL/.venv/bin/python}"
DEST="${NETAUDIT_EXPORT_DIR:-/mnt/c/Users/LENOVO/Downloads}"
[[ -f "$JOINT/joint.py" && -x "$PY" && -d "$DEST" ]] || { echo 'Moteur, Python ou destination absent'; exit 2; }
RUN="cli_ndts_$(date +%Y%m%d_%H%M%S)_$$"
set +e
python3 run_cli.py --joint "$JOINT" --cis-python "$PY" --out "$RUN" 2>&1 | tee "$RUN.log"
RC=${PIPESTATUS[0]}
set -e
printf '%s\n' "$RC" > "$RUN.exit"
tar -czf "$DEST/NETAUDIT_CLI_NDTS_RESULTATS_${RUN}.tar.gz" "$RUN" "$RUN.log" "$RUN.exit"
echo "Archive : $DEST/NETAUDIT_CLI_NDTS_RESULTATS_${RUN}.tar.gz"
exit "$RC"
