#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
ROOT=$PWD
PY=${NETAUDIT_PYTHON:-$HOME/projet-6nlg/6NLG_NETAUDIT_FINAL/.venv/bin/python}
[[ -x "$PY" ]] || PY=python3
export NETAUDIT_CIS_PYTHON=${NETAUDIT_CIS_PYTHON:-$PY}
export PYTHONDONTWRITEBYTECODE=1
DEST=${NETAUDIT_EXPORT_DIR:-/mnt/c/Users/LENOVO/Downloads}; [[ -d "$DEST" ]] || DEST=$ROOT
JOB=$(mktemp -d "$ROOT/mv08_XXXXXXXX")
trap 'rc=$?; echo "$rc" > "$JOB/exit_code"; tar -czf "$DEST/NETAUDIT_MV08_RESULTATS_$(basename "$JOB").tar.gz" -C "$JOB" .; exit "$rc"' EXIT
exec > >(tee "$JOB/replay.log") 2>&1
sha256sum -c SHA256SUMS_MV08 >/dev/null
"$PY" -m unittest -v test_mv08
(cd multi; "$PY" -m unittest -v test_mv03 test_mv04 test_mv04plus test_mv04pp test_mv04final test_mv04final2 test_mv04final3 test_mv05ab test_mv05cd test_mv06a test_mv06b test_mv06c test_mv06d)
for f in multi/samples_mv06c/*.txt; do
 n=$(basename "$f" .txt); "$PY" netaudit.py config "$f" --lab-fixture "$n" --out "$JOB/$n"
done
"$NETAUDIT_CIS_PYTHON" -c 'import ttp, pydantic'
"$PY" netaudit.py config cisco_final/fixture/original.cfg --out "$JOB/cisco_static"
"$PY" netaudit.py bundle --root cisco/joint/examples --case ssh_aligned_secure --as-of 2026-12-15T10:05:00+01:00 --out "$JOB/cisco_joint"
"$PY" cisco/cli/run_cli.py --joint "$ROOT/cisco/joint" --cis-python "$NETAUDIT_CIS_PYTHON" --out "$JOB/cli"
"$PY" - "$JOB" <<'PY'
import json,sys,pathlib
p=pathlib.Path(sys.argv[1]); load=lambda x:json.loads((p/x).read_text()); a=load('cisco_static/audit.json'); b=load('cisco_joint/audit.json'); c=load('cli/summary.json'); checks=[x for r in c['results'] for x in r['checks']]; assert len(a['controls'])==90 and len(b['controls'])==200 and len(c['results'])==8 and len(checks)==30 and all(x['match'] for x in checks) and c['local_only'] is False
(p/'gate.json').write_text(json.dumps({'status':'PASS_TARGETED_MV08','historical_tests':295,'wrapper_tests':5,'cli_assertions':30,'cisco_static_controls':90,'cisco_joint_controls':200},indent=2))
PY
echo MV08_TARGETED_PASS
