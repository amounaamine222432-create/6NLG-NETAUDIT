"""Phase 3.8: aggregate independent 6NLG IR dependency analyzers."""
from __future__ import annotations

from collections import Counter
from copy import deepcopy

from dependencies.management import analyze_management
from dependencies.interfaces import analyze_interfaces
from dependencies.monitoring import analyze_monitoring
from dependencies.routing_auth import analyze_routing_extended
from dependencies.policies import analyze_policies
from dependencies.advanced_services import analyze_advanced_services
from dependencies.source_ios15 import analyze_ios15_source


ANALYZERS = {
    "administration": analyze_management,
    "interfaces": analyze_interfaces,
    "supervision": analyze_monitoring,
    "routage": analyze_routing_extended,
    "politiques": analyze_policies,
    "services_avances": analyze_advanced_services,
}


def analyze_global(document: dict, *, partial_config: bool = True, source_text: str | None = None) -> dict:
    if not isinstance(document, dict) or document.get("contract_version") != "1.0.0":
        raise ValueError("Expected teammate router contract 1.0.0")
    sections, findings, limits = {}, [], []
    for phase, analyzer in ANALYZERS.items():
        section = analyzer(document, partial_config=partial_config)
        sections[phase] = section
        for diagnostic in section.get("diagnostics") or []:
            findings.append({"phase": phase, **deepcopy(diagnostic)})
        limits.extend({"phase": phase, "description": s} for s in section.get("coverage_limits") or [])
    if source_text is not None:
        raw_section = analyze_ios15_source(source_text, document, partial_config=partial_config)
        sections["source_ios15"] = raw_section
        for diagnostic in raw_section["diagnostics"]:
            findings.append({"phase": "source_ios15", **deepcopy(diagnostic)})
        limits.extend({"phase": "source_ios15", "description": s} for s in raw_section["coverage_limits"])
    # Preserve each phase's diagnostics and provenance, including duplicates.
    # No unverified equivalence between differently named rules is assumed.
    counts = Counter(x["phase"] for x in findings)
    unresolved = Counter()
    for finding in findings:
        reference = finding.get("reference")
        if isinstance(reference, dict) and reference.get("status") in ("MISSING", "UNKNOWN"):
            unresolved[reference["status"]] += 1
    return {"schema_version": "6nlg.dependency.global.v1", "contract_version": "1.0.0",
            "partial_config": partial_config, "cis_verdicts_included": False,
            "sections": sections, "diagnostics": findings,
            "summary": {"analyzers": len(sections), "diagnostics": len(findings),
                        "by_phase": {phase: counts[phase] for phase in sections},
                        "unresolved_reference_statuses": dict(unresolved)},
            "coverage_limits": limits,
            "phase3_1_note": "Syntax/context tests (3.1) require source-command history and are not inferred from normalized IR"}
