"""Shared native proxy normalization adapter."""

import copy
import json
import os
import sys

from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

NATIVE = (
    ROOT / "web" / "proxy_engine"
    / "proxy_audit_validation"
)

if str(NATIVE) not in sys.path:
    sys.path.insert(0, str(NATIVE))

from normalize_proxy_v4 import enrich as enrich_v4
from normalize_proxy_v5 import enrich as enrich_v5

from engines.proxy.parsing import flatten


def normalize(parsing, vendor=None, version="v5"):
    if parsing.get("schema") != "6nlg-proxy-parsing/1":
        raise ValueError("Unsupported parsing schema")

    actual_vendor = parsing.get("vendor")

    if actual_vendor not in {"squid", "nginx"}:
        raise ValueError("Unsupported proxy vendor")

    if vendor is not None and actual_vendor != vendor:
        raise ValueError("Vendor mismatch")

    if version not in {"v4", "v5"}:
        raise ValueError("Unsupported normalization version")

    ir = copy.deepcopy(parsing["native_v3_ir"])

    if ir.get("schema_version") != "1.0":
        raise ValueError("Expected native V3 IR")

    if ir["device"]["vendor"] != actual_vendor:
        raise ValueError("IR vendor mismatch")

    if list(flatten(parsing["ast"])) != parsing["directives"]:
        raise ValueError("AST/directives mismatch")

    for key in ("directives", "files", "includes", "issues"):
        if parsing[key] != ir[key]:
            raise ValueError(f"Inconsistent parsing field: {key}")

    if ir.get("context_complete") is not False:
        raise ValueError("Unqualified completeness declaration")

    if parsing.get("context_complete") is not False:
        raise ValueError("Unqualified parsing completeness")

    if ir.get("native_validation") != "NOT_RUN":
        raise ValueError("Unexpected native validation status")

    original = copy.deepcopy(ir)

    # V5 invokes V4 internally.
    result = (
        enrich_v4(ir)
        if version == "v4"
        else enrich_v5(ir)
    )

    for key in (
        "directives",
        "files",
        "includes",
        "issues",
        "reference_dependencies",
        "ordered_access_rules",
        "context_complete",
        "native_validation",
    ):
        if original.get(key) != result.get(key):
            raise ValueError(f"Native evidence modified: {key}")

    return result


def normalize_file(source, output, vendor=None, version="v5"):
    source = Path(source)

    parsing = json.loads(
        source.read_text(encoding="utf-8")
    )

    result = normalize(parsing, vendor, version)

    output = Path(output)
    output.parent.mkdir(parents=True, exist_ok=True)

    fd = os.open(
        output,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL,
        0o600,
    )

    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(result, f, indent=2, ensure_ascii=False)
        f.write("\n")

    return result
