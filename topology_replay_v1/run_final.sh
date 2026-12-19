#!/usr/bin/env bash
set -euo pipefail
ROOT=$(cd "$(dirname "$0")" && pwd)
ENGINE=$(realpath "${1:-$HOME/projet-6nlg/NETAUDIT_MV08}")
PY=${NETAUDIT_PYTHON:-$HOME/projet-6nlg/6NLG_NETAUDIT_FINAL/.venv/bin/python}
[[ -x "$PY" ]] || PY=$(command -v python3)
export PYTHONDONTWRITEBYTECODE=1
RESULTS=${NETAUDIT_RESULTS_DIR:-$HOME/projet-6nlg/NETAUDIT_TOPO_FINAL_RESULTS}
mkdir -p "$RESULTS"; RESULTS=$(realpath "$RESULTS")
case "$RESULTS/" in "$ROOT/"*|"$ENGINE/"*) echo "Sortie interdite dans les sources"; exit 2;; esac
JOB=$(mktemp -d "$RESULTS/cisco_XXXXXXXX")
DEST=${NETAUDIT_EXPORT_DIR:-/mnt/c/Users/LENOVO/Downloads}; [[ -d "$DEST" ]] || DEST="$RESULTS"
ARCHIVE="$DEST/NETAUDIT_TOPO_FINAL_$(basename "$JOB").tar.gz"
finish(){
 rc=$?; trap - EXIT
 echo "$rc" > "$JOB/exit_code"
 (cd "$JOB"; find . -type f ! -path './SHA256SUMS' -print0 |sort -z|xargs -0 sha256sum > SHA256SUMS)
 tar -czf "$ARCHIVE" -C "$JOB" .
 echo "$ARCHIVE (exit $rc)"; exit "$rc"
}
trap finish EXIT
(cd "$ROOT";sha256sum -c SHA256SUMS) > "$JOB/pack_integrity.log" 2>&1
(cd "$ENGINE";sha256sum -c "$ROOT/MV08_PATCHED.sha256") > "$JOB/engine_integrity.log" 2>&1 || { echo "Moteur différent de la version V2-D validée";exit 2; }
"$PY" -c 'import pydantic; assert pydantic.__version__.split(".")[0]=="2"'
cp -r "$ROOT/inputs" "$ROOT/bundles" "$ROOT/reference" "$ROOT/supplement" "$ROOT/qualification_policy.json" "$JOB/"
MODE=${2:---full}
case "$MODE" in
 --full) "$PY" -c 'import ttp, ttp_templates'; EXTRA=();;
 --reference-ir) EXTRA=(--reference-ir);;
 *) exit 2;;
esac
"$PY" "$ROOT/run.py" --engine "$ENGINE" --out "$JOB/audit" "${EXTRA[@]}" | tee "$JOB/replay.log"
"$PY" "$ROOT/qualification.py" --engine "$ENGINE" --out "$JOB/audit" | tee "$JOB/qualification.log"
