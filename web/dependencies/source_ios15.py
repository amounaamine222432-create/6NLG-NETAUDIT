"""Conservative source-level cross-checks when final IR loses Cisco IOS 15 history.

Only source evidence is reported; no Cisco operational semantics or CIS verdicts.
"""
from __future__ import annotations

from collections import defaultdict
import re


ACL_HEAD = re.compile(r"^ip access-list (?:standard|extended) (\S+)$", re.I)
ACL_SEQ = re.compile(r"^(\d+)\s+(?:permit|deny|remark)\b", re.I)
PREFIX_SEQ = re.compile(r"^ip prefix-list (\S+) seq (\d+)\b", re.I)
ROUTE_MAP_HEAD = re.compile(r"^route-map (\S+) (?:permit|deny) (\d+)$", re.I)
OSPF_HEADER = re.compile(r"^router ospf (\d+)(?:\s|$)", re.I)
OSPF_IF = re.compile(r"^ip ospf (\d+) area\s", re.I)
NAT_ACL = re.compile(r"^ip nat inside source list (\S+) (?:pool|interface)\s+(\S+)(.*)$", re.I)


def analyze_ios15_source(text: str, document: dict, *, partial_config: bool = True) -> dict:
    if document.get("contract_version") != "1.0.0":
        raise ValueError("Expected teammate router contract 1.0.0")
    lines = text.splitlines()
    acls = {x.get("name") for x in (document.get("security") or {}).get("acls") or []}
    declared_ospf = set()
    referenced_ospf = defaultdict(list)
    seen_acl = defaultdict(list)
    seen_prefix = defaultdict(list)
    seen_maps = defaultdict(list)
    diagnostics = []
    block_type = block_name = None
    nat_rules_ir = (document.get("nat") or {}).get("rules") or []

    def add(code, number, **details):
        diagnostics.append({"code": code, "scope": "source_ios15", "source_line": number,
                            "severity": "INFO", **details})

    for number, raw in enumerate(lines, start=1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("!") or stripped == "end":
            if stripped in ("!", "end"):
                block_type = block_name = None
            continue
        if raw == raw.lstrip():
            match = ACL_HEAD.fullmatch(stripped)
            if match:
                block_type, block_name = "acl", match.group(1)
                continue
            match = ROUTE_MAP_HEAD.fullmatch(stripped)
            if match:
                block_type = block_name = None
                seen_maps[(match.group(1), match.group(2))].append(number)
                continue
            match = PREFIX_SEQ.match(stripped)
            if match:
                seen_prefix[(match.group(1), match.group(2))].append(number)
            match = OSPF_HEADER.match(stripped)
            if match:
                declared_ospf.add(match.group(1))
            nat = NAT_ACL.match(stripped)
            if nat:
                acl, target, tail = nat.groups()
                if acl not in acls:
                    status = "UNKNOWN" if partial_config else "MISSING"
                    add("NAT_SOURCE_ACL_UNRESOLVED", number, reference={"name": acl, "status": status})
                # A NAT configuration may have side effects not representable by NATRule.
                if not any(rule.get("acl_reference") == acl for rule in nat_rules_ir):
                    add("NAT_SOURCE_RULE_NOT_REPRESENTED_IN_IR", number, acl=acl, target=target)
                if "pool " in stripped and not any(rule.get("pool_reference") == target for rule in nat_rules_ir):
                    add("NAT_SOURCE_POOL_INVENTORY_UNAVAILABLE", number, pool=target)
            block_type = block_name = None
            if stripped.startswith("interface "):
                block_type = "interface"
            elif stripped.startswith("router "):
                block_type = "router"
            continue
        if block_type == "acl":
            match = ACL_SEQ.match(stripped)
            if match:
                seen_acl[(block_name, match.group(1))].append(number)
        elif block_type == "interface":
            match = OSPF_IF.match(stripped)
            if match:
                referenced_ospf[match.group(1)].append(number)

    for (name, seq), positions in seen_acl.items():
        if len(positions) > 1:
            add("ACL_SOURCE_SEQUENCE_REDECLARED", positions[-1], name=name, sequence=seq,
                lines=positions)
    for (name, seq), positions in seen_prefix.items():
        if len(positions) > 1:
            add("PREFIX_SOURCE_SEQUENCE_REDECLARED", positions[-1], name=name, sequence=seq,
                lines=positions)
    for (name, seq), positions in seen_maps.items():
        if len(positions) > 1:
            add("ROUTE_MAP_SOURCE_SEQUENCE_REDECLARED", positions[-1], name=name, sequence=seq,
                lines=positions)
    for process, positions in referenced_ospf.items():
        if process not in declared_ospf:
            add("OSPF_PROCESS_NOT_EXPLICITLY_DECLARED", positions[0], process=process,
                referenced_at=positions,
                note="An interface OSPF binding may create an implicit process; not proof of invalid config")
    return {"schema_version": "6nlg.dependency.source_ios15.v1", "diagnostics": diagnostics,
            "cis_verdicts_included": False, "partial_config": partial_config,
            "coverage_limits": ["Source-level findings do not prove router configuration acceptance",
                                "Repeated route-map sequences can be intentional re-entry; not always duplicate effective state",
                                "NAT pool availability cannot be resolved with contract IR 1.0.0"]}
