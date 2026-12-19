#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
sha256sum -c SHA256SUMS >/dev/null
PY="${NETAUDIT_CIS_PYTHON:-$HOME/projet-6nlg/6NLG_NETAUDIT_FINAL/.venv/bin/python}"
OUT="$PWD/retest_snmp_$(date +%Y%m%d_%H%M%S)_$$"; mkdir -p "$OUT"
(cd engine; "$PY" -m unittest test_snmp_lab_final test_lab_native test_snmp_acl_conditional -v) 2>&1 | tee "$OUT/tests.log"
for f in fixture fixture02; do
 mkdir -p "$OUT/$f"; cp "$f"/* "$OUT/$f/"
 (cd engine; "$PY" audit_cli.py --ir "../$f/02_normalisation_ir.json" --mode both --declare-complete --assume-ios15-defaults --lab-profile "../$f/lab_profile.json" --out "$OUT/$f/audit") | tee "$OUT/$f/summary.log"
done
DEST=/mnt/c/Users/LENOVO/Downloads; [ -d "$DEST" ] || DEST="$PWD"
ARCHIVE="$DEST/NETAUDIT_CIS90_SNMP_FINAL_RESULTATS_$(date +%Y%m%d_%H%M%S).tar.gz"
tar -czf "$ARCHIVE" -C "$OUT" .
echo "ARCHIVE $ARCHIVE"
