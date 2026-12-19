#!/usr/bin/env bash
# Full targeted P6-C campaign, with historical engines read-only.
set -euo pipefail
umask 077
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
BASE="$PWD"
export PYTHONDONTWRITEBYTECODE=1
python3 -c 'import joint; print("Distribution:",joint.verify_distribution(),"files")'
DEST="${NETAUDIT_EXPORT_DIR:-/mnt/c/Users/LENOVO/Downloads}"
[[ -d "$DEST" ]] || DEST="$BASE/exports"
mkdir -p "$DEST"
DEST="$(cd "$DEST" && pwd)"
RUN=$(mktemp -d "$BASE/p6c_$(date +%Y%m%d_%H%M%S)_XXXXXX")
mkdir "$RUN/regressions"
WORK=$(mktemp -d "$BASE/.p6c_runtime_XXXXXX")
# Keep private runtime evidence on failure; remove on successful completion.
trap 'rc=$?; if [[ $rc == 0 ]]; then rm -rf -- "$WORK"; else printf "Private diagnostic directory: %s\n" "$WORK"; fi' EXIT
record() {
 local name="$1"; shift
 local rc=0
 "$@" > "$RUN/$name.log" 2>&1 || rc=$?
 printf '%s\n' "$rc" > "$RUN/$name.rc"
 printf '%s: exit %s\n' "$name" "$rc"
 tail -n 8 "$RUN/$name.log"
}
python3 - "$WORK" <<'PY'
import pathlib,sys,joint
joint.prep(pathlib.Path(sys.argv[1]))
PY
record unit_tests python3 -m unittest discover -s "$BASE/tests" -v
record preflight python3 "$BASE/select_cis_python.py" --engine "$WORK/cis_engine" --out "$RUN/preflight.json"
if [[ "$(cat "$RUN/preflight.rc")" == 0 ]]; then
  export NETAUDIT_CIS_PYTHON="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["selected"])' "$RUN/preflight.json")"
  record joint python3 "$BASE/qualify_joint.py" --cis-python "$NETAUDIT_CIS_PYTHON" --out "$RUN/qualification"
else
  printf '2\n' > "$RUN/joint.rc"
  echo 'CIS raw preflight failed; shared CFG campaign cannot qualify.' > "$RUN/joint.log"
fi
# Replay exact bundled NDTS version, including its dependencies and corpus.
record ndts_regression env NETAUDIT_EXPORT="$RUN/regressions" NETAUDIT_P2_DIR="$WORK/ndts/dependencies/P2_FINAL" NETAUDIT_P3_DIR="$WORK/ndts/dependencies/P3_FINAL" NETAUDIT_P4_DIR="$WORK/ndts/dependencies/P4_FINAL" NETAUDIT_CORPUS="$WORK/ndts/dependencies/corpus" bash "$WORK/ndts/run_complete.sh"
if [[ "$(cat "$RUN/preflight.rc")" == 0 ]]; then
  record cis_regression env NETAUDIT_EXPORT_DIR="$RUN/regressions" NETAUDIT_CIS_ENGINE=installed bash "$WORK/cis/run_p6b.sh"
else
  printf '2\n' > "$RUN/cis_regression.rc"
  echo 'CIS raw preflight failed; historical replay not run.' > "$RUN/cis_regression.log"
fi
RC=0
python3 "$BASE/final_gate.py" "$RUN" | tee "$RUN/final_gate.log" || RC=$?
printf '%s\n' "$RC" > "$RUN/final.rc"
# Only this fixed synthetic campaign and the existing sanitized replay exports.
# Native historic raw captures and their private engine logs remain outside the export.
ARCHIVE="$DEST/NETAUDIT_P6_C_JOINT_RESULTATS_$(basename "$RUN").tar.gz"
tar -czf "$ARCHIVE" -C "$RUN" .
tar -tzf "$ARCHIVE" >/dev/null
printf 'Archive : %s\n' "$ARCHIVE"
exit "$RC"
