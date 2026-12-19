"""Analyze native proxy verdict transitions."""

import json

from pathlib import Path
from collections import Counter
from tempfile import TemporaryDirectory

from engines.proxy.audit import audit_config

ROOT = Path(
    "web/proxy_engine/benchmark_complex_10"
).resolve()

transitions = {
    "partial_to_complete": Counter(),
    "actual_to_lab": Counter(),
}

with TemporaryDirectory() as tmp:
    tmp = Path(tmp)

    for vendor, prefix, filename in [
        ("squid", "SQ", "squid.conf"),
        ("nginx", "NG", "nginx.conf"),
    ]:
        for i in range(1, 6):
            case = f"{prefix}-C{i:02d}"
            cfg = ROOT / case / filename

            reports = {}

            for label, scope, profile in [
                ("partial", "partial", "actual"),
                ("actual", "complete", "actual"),
                ("lab", "complete", "lab"),
            ]:
                report = audit_config(
                    cfg,
                    tmp / f"{case}_{label}",
                    vendor,
                    scope=scope,
                    profile=profile,
                )

                reports[label] = {
                    r["id"]: r
                    for r in report["audit"]["results"]
                }

            assert (
                reports["partial"].keys()
                == reports["actual"].keys()
                == reports["lab"].keys()
            )

            print(f"\n===== {case} =====")

            for rid, partial in reports["partial"].items():
                actual = reports["actual"][rid]
                lab = reports["lab"][rid]

                a = partial["status"]
                b = actual["status"]
                c = lab["status"]

                transitions["partial_to_complete"][
                    f"{a} -> {b}"
                ] += 1

                transitions["actual_to_lab"][
                    f"{b} -> {c}"
                ] += 1

                if b == "UNKNOWN" or b != c:
                    print(f"\nCONTROL: {rid}")
                    print(f"Partial : {a}")
                    print(f"Actual  : {b}")
                    print(f"Lab     : {c}")

                    print("ACTUAL DETAILS:")
                    print(json.dumps(
                        actual,
                        indent=2,
                        ensure_ascii=False,
                    ))

                    print("LAB DETAILS:")
                    print(json.dumps(
                        lab,
                        indent=2,
                        ensure_ascii=False,
                    ))

print("\n===== TRANSITION SUMMARY =====")

for name, counts in transitions.items():
    print(f"\n{name}:")
    print(json.dumps(dict(counts), indent=2))

    assert sum(counts.values()) == 330

print("\nP5 TRANSITION ANALYSIS COMPLETE")
