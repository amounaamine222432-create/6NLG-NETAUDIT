"""Native proxy complementarity without automatic verdict replacement."""

import json
import os

from pathlib import Path
from collections import Counter

from engines.proxy.audit import audit_config


def review(config, out, vendor, *, root=None, confirm_lab=False):

    if vendor not in {"squid", "nginx"}:
        raise ValueError("Unsupported proxy vendor")

    if confirm_lab is not True:
        raise ValueError("Explicit LAB confirmation required")

    config = Path(config).resolve(strict=True)
    root = Path(root or config.parent).resolve(strict=True)

    if not config.is_file() or not config.is_relative_to(root):
        raise ValueError("Invalid configuration scope")

    out = Path(out).resolve()
    out.mkdir(mode=0o700, parents=True, exist_ok=False)

    reports = {}

    for label, scope, profile in [
        ("partial", "partial", "actual"),
        ("actual", "complete", "actual"),
        ("lab", "complete", "lab"),
    ]:
        reports[label] = audit_config(
            config,
            out / label,
            vendor,
            scope=scope,
            profile=profile,
            root=root,
        )

    rows = {
        label: {
            r["id"]: r
            for r in report["audit"]["results"]
        }
        for label, report in reports.items()
    }

    if not (
        rows["partial"].keys()
        == rows["actual"].keys()
        == rows["lab"].keys()
    ):
        raise ValueError("Control catalogue mismatch")

    # Ensure that all three audits use the same policy.
    if not (
        reports["partial"]["policy"]
        == reports["actual"]["policy"]
        == reports["lab"]["policy"]
    ):
        raise ValueError("Policy mismatch")

    # Check that the parsed configuration has not changed.
    if not (
        reports["partial"]["parsing"]["ast"]
        == reports["actual"]["parsing"]["ast"]
        == reports["lab"]["parsing"]["ast"]
    ):
        raise ValueError("Configuration changed between audits")

    static_transitions = Counter()
    lab_transitions = Counter()

    candidates = []
    static_candidates = []
    changed_known = []

    for rid, actual in rows["actual"].items():

        partial = rows["partial"][rid]
        lab = rows["lab"][rid]

        a = partial["status"]
        b = actual["status"]
        c = lab["status"]

        static_transitions[f"{a} -> {b}"] += 1
        lab_transitions[f"{b} -> {c}"] += 1

        if a == "UNKNOWN" and b != "UNKNOWN":
            static_candidates.append({
                "id": rid,
                "title": actual["title"],
                "initial_verdict": a,
                "candidate_verdict": b,
                "candidate_reason": actual.get("reason"),
                "qualification": "STATIC_DECLARED_COMPLETE",
                "completeness_verified": False,
                "automatic_application": False,
            })

        if b != "UNKNOWN" and b != c:
            changed_known.append({
                "id": rid,
                "actual_verdict": b,
                "lab_verdict": c,
            })

        if b == "UNKNOWN":
            candidates.append({
                "id": rid,
                "title": actual["title"],
                "static_verdict": b,
                "static_reason": actual.get("reason"),
                "candidate_verdict": c,
                "candidate_reason": lab.get("reason"),
                "assumption": lab.get("assumption"),
                "evidence": lab.get("evidence", []),
                "verification_remaining":
                    actual.get("verification_remaining"),
                "qualification": "LAB_SYNTHETIC_ONLY",
                "actual_audit_verdict": b,
                "automatic_application": False,
            })

    resolved = sum(
        c["candidate_verdict"] in {"PASS", "FAIL", "N/A"}
        for c in candidates
    )

    result = {
        "schema": "6nlg-proxy-complementarity/1",
        "vendor": vendor,
        "mode": "LAB_SYNTHETIC",
        "production_compliance": False,
        "completeness_verified": False,
        "operational_evidence_verified": False,
        "runtime_validation": "NOT_RUN",
        "automatic_application": False,
        "actual_verdicts_unchanged": True,

        "partial_counts":
            reports["partial"]["audit"]["counts"],

        "actual_counts":
            reports["actual"]["audit"]["counts"],

        "lab_counts":
            reports["lab"]["audit"]["counts"],

        "static_transitions": dict(static_transitions),
        "lab_transitions": dict(lab_transitions),

        "native_unknown": len(candidates),
        "candidate_resolved": resolved,
        "hypothetical_remaining_unknown":
            len(candidates) - resolved,

        "static_candidates": static_candidates,
        "candidates": candidates,
        "changed_known_in_lab": changed_known,

        "limitations": [
            "Declared completeness is not verified.",
            "LAB assumptions are not operational evidence.",
            "Actual audit verdicts are not replaced.",
            "Runtime TLS negotiation is not validated.",
        ],
    }

    destination = out / "complementarity.json"

    fd = os.open(
        destination,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL,
        0o600,
    )

    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(result, f, indent=2, ensure_ascii=False)
        f.write("\n")

    return result
