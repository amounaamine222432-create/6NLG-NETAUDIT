#!/usr/bin/env python3
"""P2 native proxy parsing equivalence validation."""

import json
from pathlib import Path
from collections import Counter

from engines.squid.parsing import parse_config as parse_squid
from engines.nginx.parsing import parse_config as parse_nginx

from web.proxy_engine.proxy_audit_validation.parse_normalize_proxy_v3 import (
    process,
    flatten,
)

ROOT = Path("web/proxy_engine/benchmark_complex_10").resolve()

counts = Counter()
failures = []
reports = []

for vendor, prefix, filename, parser in [
    ("squid", "SQ", "squid.conf", parse_squid),
    ("nginx", "NG", "nginx.conf", parse_nginx),
]:
    for i in range(1, 6):
        case = f"{prefix}-C{i:02d}"
        config = ROOT / case / filename
        root = config.parent

        native_ast, native_ir = process(
            config,
            vendor,
            root,
            "synthetic",
        )

        actual = parser(config, root=root)

        expected_ir = dict(native_ir)
        expected_ir["context_complete"] = False

        checks = {
            "ast": actual["ast"] == native_ast,
            "directives": (
                actual["directives"]
                == list(flatten(native_ast))
            ),
            "files": actual["files"] == native_ir["files"],
            "includes": (
                actual["includes"] == native_ir["includes"]
            ),
            "issues": actual["issues"] == native_ir["issues"],
            "ir_v3": actual["native_v3_ir"] == expected_ir,
            "context_safe": actual["context_complete"] is False,
            "native_validation": (
                actual["native_validation"] == "NOT_RUN"
            ),
        }

        for name, passed in checks.items():
            counts["total"] += 1
            if passed:
                counts["pass"] += 1
            else:
                failures.append(f"{case}: {name}")

        counts["cases"] += 1
        counts["directives"] += len(actual["directives"])
        counts["includes"] += len(actual["includes"])

        row = {
            "case": case,
            "vendor": vendor,
            "directives": len(actual["directives"]),
            "files": actual["files"],
            "includes": actual["includes"],
            "issues": actual["issues"],
            "checks": checks,
        }

        reports.append(row)

        status = "PASS" if all(checks.values()) else "FAIL"

        print(
            f"[{status}] {case}: "
            f"{sum(checks.values())}/{len(checks)} checks | "
            f"{len(actual['directives'])} directives | "
            f"{len(actual['includes'])} includes"
        )

        for inc in actual["includes"]:
            print(
                f"       INCLUDE: {inc['pattern']} "
                f"-> {inc['resolved']}"
            )

        for issue in actual["issues"]:
            print(f"       ISSUE: {issue}")

print("\n===== P2 VALIDATION SUMMARY =====")
print(json.dumps(dict(counts), indent=2))
print("Failures:", failures)

assert counts["cases"] == 10
assert counts["total"] == 80
assert not failures, failures

print("\nP2 NATIVE EQUIVALENCE: 80/80 PASS")
