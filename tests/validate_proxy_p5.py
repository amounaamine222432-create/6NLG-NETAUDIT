"""Validate proxy complementarity and verdict preservation."""

import json

from pathlib import Path
from collections import Counter
from tempfile import TemporaryDirectory

from engines.proxy.complementarity import review

ROOT = Path(
    "web/proxy_engine/benchmark_complex_10"
).resolve()

totals = Counter()
failures = []

with TemporaryDirectory() as tmp:
    tmp = Path(tmp)

    for vendor, prefix, filename in [
        ("squid", "SQ", "squid.conf"),
        ("nginx", "NG", "nginx.conf"),
    ]:
        for i in range(1, 6):
            case = f"{prefix}-C{i:02d}"
            cfg = ROOT / case / filename

            out = tmp / case

            report = review(
                cfg,
                out,
                vendor,
                confirm_lab=True,
            )

            actual = json.loads(
                (out / "actual/audit.json").read_text()
            )

            lab = json.loads(
                (out / "lab/audit.json").read_text()
            )

            partial = json.loads(
                (out / "partial/audit.json").read_text()
            )

            actual_rows = {
                r["id"]: r
                for r in actual["audit"]["results"]
            }

            lab_rows = {
                r["id"]: r
                for r in lab["audit"]["results"]
            }

            expected_unknown = 1 if vendor == "squid" else 0

            checks = {
                "native_unknown":
                    report["native_unknown"] == expected_unknown,

                "candidate_resolved":
                    report["candidate_resolved"] == expected_unknown,

                "hypothetical_remaining":
                    report["hypothetical_remaining_unknown"] == 0,

                "actual_counts_preserved":
                    report["actual_counts"] == actual["audit"]["counts"],

                "lab_counts":
                    report["lab_counts"] == lab["audit"]["counts"],

                "partial_counts":
                    report["partial_counts"] == partial["audit"]["counts"],

                "actual_unchanged":
                    report["actual_verdicts_unchanged"] is True,

                "no_automatic_application":
                    report["automatic_application"] is False,

                "synthetic_only":
                    report["mode"] == "LAB_SYNTHETIC",

                "no_operational_claim":
                    report["operational_evidence_verified"] is False,

                "no_production_claim":
                    report["production_compliance"] is False,

                "known_verdicts_preserved":
                    not report["changed_known_in_lab"],

                "candidate_binding":
                    all(
                        actual_rows[c["id"]]["status"]
                        == c["actual_audit_verdict"]
                        == "UNKNOWN"
                        and lab_rows[c["id"]]["status"]
                        == c["candidate_verdict"]
                        for c in report["candidates"]
                    ),

                "candidate_identity":
                    (
                        report["candidates"][0]["id"] == "SQ-18"
                        and report["candidates"][0]["candidate_verdict"] == "FAIL"
                    ) if vendor == "squid"
                    else not report["candidates"],

                "runtime_not_validated":
                    report["runtime_validation"] == "NOT_RUN",
            }

            for name, passed in checks.items():
                totals["checks"] += 1

                if passed:
                    totals["passed"] += 1
                else:
                    failures.append(f"{case}: {name}")

            totals["cases"] += 1
            totals["native_unknown"] += report["native_unknown"]
            totals["resolved"] += report["candidate_resolved"]

            totals["static_candidates"] += len(
                report["static_candidates"]
            )

            totals["hypothetical_remaining"] += (
                report["hypothetical_remaining_unknown"]
            )

            status = "PASS" if all(checks.values()) else "FAIL"

            print(
                f"[{status}] {case}: "
                f"{sum(checks.values())}/15 checks | "
                f"UNKNOWN={report['native_unknown']} | "
                f"LAB candidates={report['candidate_resolved']}"
            )

print("\n===== P5 SUMMARY =====")
print(json.dumps(dict(totals), indent=2))
print("Failures:", failures)

assert totals["cases"] == 10
assert totals["checks"] == 150
assert totals["native_unknown"] == 5
assert totals["resolved"] == 5
assert totals["static_candidates"] == 265
assert totals["hypothetical_remaining"] == 0
assert not failures, failures

print("\nP5 COMPLEMENTARITY: 150/150 PASS")
