#!/usr/bin/env python3
"""Validate native proxy normalization equivalence."""

import copy
import json

from pathlib import Path
from collections import Counter
from tempfile import TemporaryDirectory

from engines.squid.parsing import parse_config as parse_sq
from engines.nginx.parsing import parse_config as parse_ng

from engines.squid.normalization import normalize as norm_sq
from engines.nginx.normalization import normalize as norm_ng

from engines.proxy.normalization import normalize_file

from normalize_proxy_v4 import enrich as native_v4
from normalize_proxy_v5 import enrich as native_v5

ROOT = Path(
    "web/proxy_engine/benchmark_complex_10"
).resolve()

counts = Counter()
failures = []

for vendor, prefix, filename, parser, normalizer in [
    ("squid", "SQ", "squid.conf", parse_sq, norm_sq),
    ("nginx", "NG", "nginx.conf", parse_ng, norm_ng),
]:
    for i in range(1, 6):
        case = f"{prefix}-C{i:02d}"
        config = ROOT / case / filename

        parsed = parser(config, root=config.parent)
        original = copy.deepcopy(parsed)

        ir3 = parsed["native_v3_ir"]

        expected4 = native_v4(copy.deepcopy(ir3))
        expected5 = native_v5(copy.deepcopy(ir3))

        actual4 = normalizer(parsed, "v4")
        actual5 = normalizer(parsed, "v5")

        checks = {
            "v4_exact": actual4 == expected4,
            "v5_exact": actual5 == expected5,

            "v4_schema":
                actual4["schema_version"] == "1.1",

            "v5_schema":
                actual5["schema_version"] == "1.2",

            "directives":
                actual5["directives"] == ir3["directives"],

            "includes":
                actual5["includes"] == ir3["includes"],

            "issues":
                actual5["issues"] == ir3["issues"],

            "semantic_contexts":
                actual5["semantic_contexts"]
                == actual4["semantic_contexts"],

            "groups_preserved":
                all(
                    all(d in actual5["groups"][g] for d in items)
                    for g, items in actual4["groups"].items()
                ),

            "ordered_access_rules":
                actual5.get("ordered_access_rules")
                == ir3.get("ordered_access_rules"),

            "input_unchanged":
                parsed == original,

            "context_safe":
                actual5["context_complete"] is False,
        }

        with TemporaryDirectory() as tmp:
            src = Path(tmp) / "parsing.json"
            dst = Path(tmp) / "ir.json"

            src.write_text(
                json.dumps(parsed),
                encoding="utf-8",
            )

            normalize_file(src, dst, vendor)

            restored = json.loads(dst.read_text())

            checks["json_roundtrip"] = restored == actual5

        for name, passed in checks.items():
            counts["total"] += 1

            if passed:
                counts["pass"] += 1
            else:
                failures.append(f"{case}: {name}")

        counts["cases"] += 1
        counts["directives"] += len(ir3["directives"])

        counts["unclassified_v4"] += len(
            actual4["unclassified_directives"]
        )

        counts["unclassified_v5"] += len(
            actual5["unclassified_directives"]
        )

        counts["semantic_contexts"] += len(
            actual5["semantic_contexts"]
        )

        status = "PASS" if all(checks.values()) else "FAIL"

        print(
            f"[{status}] {case}: "
            f"{sum(checks.values())}/{len(checks)} | "
            f"directives={len(ir3['directives'])} | "
            f"groups={len(actual5['groups'])} | "
            f"contexts={len(actual5['semantic_contexts'])} | "
            f"unclassified V4="
            f"{len(actual4['unclassified_directives'])} | "
            f"V5={len(actual5['unclassified_directives'])}"
        )

print("\n===== P3 NORMALIZATION SUMMARY =====")
print(json.dumps(dict(counts), indent=2))
print("Failures:", failures)

assert counts["cases"] == 10
assert counts["total"] == 130
assert not failures, failures

print("\nP3 NATIVE EQUIVALENCE: 130/130 PASS")
