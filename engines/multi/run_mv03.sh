#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
PY="${NETAUDIT_PYTHON:-$HOME/projet-6nlg/6NLG_NETAUDIT_FINAL/.venv/bin/python}"
[[ -x "$PY" ]] || PY=python3
sha256sum -c SHA256SUMS >/dev/null
"$PY" -m unittest -v test_mv03
mkdir -p results_wsl
for cfg in samples/*/*.txt; do
  name=$(basename "$cfg" .txt)
  "$PY" mv03.py "$cfg" --out "results_wsl/$name"
done
DEST=/mnt/c/Users/LENOVO/Downloads
[[ -d "$DEST" ]] || DEST="$PWD"
tar -czf "$DEST/NETAUDIT_MV03_RESULTATS_$(date +%Y%m%d_%H%M%S).tar.gz" results_wsl
