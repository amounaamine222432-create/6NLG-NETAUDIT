#!/usr/bin/env python3
"""Validate proxy audit adapter equivalence."""

import json
import subprocess
import sys

from collections import Counter
from pathlib import Path
from tempfile import TemporaryDirectory

from engines.squid.audit import audit_config as audit_sq
from engines.nginx.audit import audit_config as audit_ng

ROOT = Path(__file__).resolve().parents[1]

WORKER = ROOT / "web/netaudit_proxy/worker.py"

BENCH = (
    ROOT / "web/proxy_engine/benchmark_complex_10"
)

MODES = [
    ("partial", "actual"),
    ("complete", "actual"),
    ("complete", "lab"),
]

counts = Counter()
failures = []
distributions = {}

with TemporaryDirectory() as tmp:
    tmp = Path(tmp)

    for scope, profile in MODES:
        mode = f"{scope}_{profile}"
        distribution = Counter()

        print(f"\n===== MODE {mode} =====")

        for vendor, prefix, filename, adapter in [
            ("squid", "SQ", "squid.conf", audit_sq),
            ("nginx", "NG", "nginx.conf", audit_ng),
        ]:
            for i in range(1, 6):
                case = f"{prefix}-C{i:02d}"
                cfg = BENCH / case / filename

                native_path = (
                    tmp / f"{mode}_{case}_native.json"
                )

                subprocess.run(
                    [
                        sys.executable,
                        str(WORKER),
                        "--root", str(cfg.parent),
                        "--entry", str(cfg),
                        "--vendor", vendor,
                        "--scope", scope,
                        "--profile", profile,
                        "--out", str(native_path),
                    ],
                    cwd=ROOT,
                    check=True,
                    timeout=90,
                )

                expected = json.loads(
                    native_path.read_text()
                )

                actual = adapter(
                    cfg,
                    tmp / f"{mode}_{case}_adapter",
                    scope=scope,
                    profile=profile,
                )

                checks = {
                    "metadata":
                        actual["meta"] == expected["meta"],

                    "parsing":
                        actual["parsing"] == expected["parsing"],

                    "ir":
                        actual["ir"] == expected["ir"],

                    "policy":
                        actual["policy"] == expected["policy"],

                    "counts":
                        actual["audit"]["counts"]
                        == expected["audit"]["counts"],

                    "controls":
                        actual["audit"]["results"]
                        == expected["audit"]["results"],

                    "diagnostics":
                        actual["classification_diagnostics_effective"]
                        == expected["classification_diagnostics_effective"],
                }

                old_rows = {
                    r["id"]: r
                    for r in expected["audit"]["results"]
                }

                new_rows = {
                    r["id"]: r
                    for r in actual["audit"]["results"]
                }

                for rid, old in old_rows.items():
                    counts["verdicts"] += 1

                    if (
                        rid in new_rows
                        and new_rows[rid]["status"]
                        == old["status"]
                    ):
                        counts["verdicts_pass"] += 1
                    else:
                        failures.append(
                            f"{mode}/{case}/{rid}"
                        )

                for name, ok in checks.items():
                    counts["checks"] += 1

                    if ok:
                        counts["checks_pass"] += 1
                    else:
                        failures.append(
                            f"{mode}/{case}/{name}"
                        )

                distribution.update(
                    actual["audit"]["counts"]
                )

                counts["audits"] += 1

                status = (
                    "PASS" if all(checks.values())
                    else "FAIL"
                )

                print(
                    f"[{status}] {case} | "
                    f"{sum(checks.values())}/7 checks | "
                    f"{len(new_rows)} controls"
                )

        distributions[mode] = dict(distribution)

print("\n===== P4 SUMMARY =====")
print(json.dumps(dict(counts), indent=2))

print("\n===== DISTRIBUTIONS =====")
print(json.dumps(distributions, indent=2))

print("\nFailures:", failures)

assert counts["audits"] == 30
assert counts["verdicts"] == 990
assert counts["checks"] == 210
assert not failures, failures

print("\nP4 VERDICTS: 990/990 PASS")
print("P4 REPORT CHECKS: 210/210 PASS")
