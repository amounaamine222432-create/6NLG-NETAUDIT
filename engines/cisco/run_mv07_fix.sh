#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
ROOT="$PWD"
export NETAUDIT_CIS_PYTHON="${NETAUDIT_CIS_PYTHON:-$HOME/projet-6nlg/6NLG_NETAUDIT_FINAL/.venv/bin/python}"
DEST="${NETAUDIT_EXPORT_DIR:-/mnt/c/Users/LENOVO/Downloads}"
mkdir -p "$DEST"
JOB=$(mktemp -d "$ROOT/mv07fix_XXXXXXXX")
[[ -x "$NETAUDIT_CIS_PYTHON" ]] || { echo 'Python CIS absent'; exit 2; }
"$NETAUDIT_CIS_PYTHON" -c 'import ttp'
set +e
python3 cli/run_cli.py --joint "$ROOT/joint" --cis-python "$NETAUDIT_CIS_PYTHON" --out "$JOB/cli" 2>&1 | tee "$JOB/replay.log"
RC=${PIPESTATUS[0]}
set -e
python3 - "$JOB" "$RC" <<'PY'
import json,sys,pathlib
p=pathlib.Path(sys.argv[1]); rc=int(sys.argv[2]); s=p/'cli/summary.json'
r=json.loads(s.read_text()) if s.exists() else {}; rows=r.get('results',[]); checks=[c for x in rows for c in x.get('checks',[])]; ok=rc==0 and len(rows)==8 and all(x['status']=='PASS' for x in rows) and len(checks)==30 and all(c['match'] for c in checks) and r.get('local_only') is False
(p/'gate.json').write_text(json.dumps({'status':'PASS' if ok else 'FAIL','cases':len(rows),'assertions':len(checks),'matched':sum(c['match'] for c in checks),'exit_code':rc},indent=2)); print('MV07_FIX_CLI_PASS' if ok else 'MV07_FIX_REVIEW_REQUIRED')
PY
tar -czf "$DEST/NETAUDIT_MV07_FIX_RESULTATS_$(basename "$JOB").tar.gz" -C "$JOB" .
cat "$JOB/gate.json"
python3 -c 'import json,sys;sys.exit(json.load(open(sys.argv[1]))["status"]!="PASS")' "$JOB/gate.json"
