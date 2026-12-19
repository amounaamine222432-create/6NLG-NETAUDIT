#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
sha256sum -c SHA256SUMS >/dev/null
PY="${NETAUDIT_CIS_PYTHON:-$HOME/projet-6nlg/6NLG_NETAUDIT_FINAL/.venv/bin/python}"
OUT="$PWD/retest_$(date +%Y%m%d_%H%M%S)_$$"
mkdir -p "$OUT"
(cd engine; "$PY" -m unittest test_lab_native -v) 2>&1 | tee "$OUT/tests.log"
(cd engine; "$PY" audit_cli.py --ir ../fixture/02_normalisation_ir.json --mode both --declare-complete --assume-ios15-defaults --lab-profile ../fixture/lab_profile.json --out "$OUT/audit")
cp fixture/{01_parsing.json,02_normalisation_ir.json,R-TEST-01-enriched.cfg,lab_profile.json} "$OUT/"
DEST="/mnt/c/Users/LENOVO/Downloads"; [ -d "$DEST" ] || DEST="$PWD"
tar -czf "$DEST/NETAUDIT_SINGLE_NATIVE_RESULTATS_$(date +%Y%m%d_%H%M%S).tar.gz" -C "$OUT" .
