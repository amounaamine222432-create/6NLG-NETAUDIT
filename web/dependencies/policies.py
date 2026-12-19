"""6NLG phase 3.6: non-mutating policy dependency checks for IR contract v1.0.0."""
from __future__ import annotations

from collections import Counter
from ipaddress import ip_network


def rows(obj, key):
    value = obj.get(key) if isinstance(obj, dict) else None
    return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []


def analyze_policies(document: dict, *, partial_config: bool = True) -> dict:
    if not isinstance(document, dict) or document.get("contract_version") != "1.0.0":
        raise ValueError("Expected router contract version 1.0.0")
    security = document.get("security") or {}
    policies = document.get("routing_policies") or {}
    acls, prefixes, maps = (rows(security, "acls"), rows(policies, "prefix_lists"), rows(policies, "route_maps"))
    diagnostics, references = [], []
    acl_names = {x.get("name") for x in acls if x.get("name")}
    prefix_names = {x.get("name") for x in prefixes if x.get("name")}
    map_names = {x.get("name") for x in maps if x.get("name")}
    community_names = {x.get("name") for x in rows(policies, "community_lists") if x.get("name")}
    interface_names = {x.get("name") for x in rows(document, "interfaces") if x.get("name")}

    def emit(code, scope, **details):
        diagnostics.append({"code": code, "scope": scope, **details})

    def duplicates(items, kind, scope):
        for identity, count in Counter(str(x) for x in items if x is not None).items():
            if count > 1:
                emit(f"DUPLICATE_{kind}", scope, identity=identity, count=count)

    def ref(name, allowed, kind, scope, *, family=None):
        if name in (None, ""):
            return
        status = "RESOLVED" if name in allowed else ("UNKNOWN" if partial_config else "MISSING")
        record = {"kind": kind, "name": name, "scope": scope, "status": status}
        references.append(record)
        if status != "RESOLVED":
            emit("POLICY_REFERENCE_UNRESOLVED", scope, reference=record)
        if family and status == "RESOLVED":
            candidates = acls if kind == "acl" else prefixes
            families = {x.get("family") for x in candidates if x.get("name") == name}
            if families and family not in families and not (kind == "acl" and families & {"mixed", "unknown"}):
                emit("POLICY_FAMILY_MISMATCH", scope, reference=record, expected_family=family,
                     observed_families=sorted(str(f) for f in families))

    duplicates([x.get("name") for x in acls], "ACL_NAME", "acls")
    duplicates([(x.get("name"), x.get("family")) for x in prefixes], "PREFIX_LIST_NAME_FAMILY", "prefix_lists")
    duplicates([x.get("name") for x in maps], "ROUTE_MAP_NAME", "route_maps")

    for acl in acls:
        scope = f"acl:{acl.get('name')}"
        entries = rows(acl, "entries")
        duplicates([x.get("sequence") for x in entries], "ACL_SEQUENCE", scope)
        for i, entry in enumerate(entries):
            escope = f"{scope}:entry:{i}"
            if entry.get("action") == "unknown":
                emit("ACL_ACTION_UNKNOWN", escope)
            for key in ("source", "destination"):
                addr = entry.get(key)
                if not isinstance(addr, dict):
                    continue
                if addr.get("kind") == "object_group":
                    emit("ACL_OBJECT_GROUP_NOT_IN_CONTRACT", escope, name=addr.get("name"))
                if addr.get("kind") == "any" and addr.get("address_family") and acl.get("family") in ("ipv4", "ipv6"):
                    if addr["address_family"] != acl["family"]:
                        emit("ACL_ADDRESS_FAMILY_MISMATCH", escope, field=key)
            if (entry.get("source_port") or entry.get("destination_port")) and entry.get("protocol") not in ("tcp", "udp", "6", "17"):
                emit("ACL_PORT_PROTOCOL_MISMATCH", escope, protocol=entry.get("protocol"))
        if acl.get("entries") is None:
            emit("POLICY_CONTENT_NOT_OBSERVED", scope)

    for prefix in prefixes:
        scope = f"prefix_list:{prefix.get('name')}:{prefix.get('family')}"
        entries = rows(prefix, "entries")
        duplicates([x.get("sequence") for x in entries], "PREFIX_SEQUENCE", scope)
        for index, entry in enumerate(entries):
            try:
                network = ip_network(str(entry["prefix"]), strict=False)
                expected = 4 if prefix.get("family") == "ipv4" else 6
                if network.version != expected:
                    emit("PREFIX_FAMILY_MISMATCH", scope, entry=index)
                low, high = entry.get("ge"), entry.get("le")
                if (low is not None and not network.prefixlen <= low <= network.max_prefixlen) or (high is not None and not network.prefixlen <= high <= network.max_prefixlen) or (low is not None and high is not None and low > high):
                    emit("PREFIX_LENGTH_INVALID", scope, entry=index)
            except (ValueError, KeyError, TypeError):
                emit("PREFIX_INVALID", scope, entry=index)
        if prefix.get("entries") is None:
            emit("POLICY_CONTENT_NOT_OBSERVED", scope)

    for policy in maps:
        scope = f"route_map:{policy.get('name')}"
        statements = rows(policy, "statements")
        duplicates([x.get("identifier") for x in statements], "ROUTE_MAP_SEQUENCE", scope)
        for index, stmt in enumerate(statements):
            sscope = f"{scope}:statement:{stmt.get('identifier', index)}"
            if stmt.get("decision") in (None, "unknown"):
                emit("ROUTE_MAP_DECISION_NOT_OBSERVED", sscope)
            for match in rows(stmt, "matches"):
                kind = match.get("kind")
                if kind == "acl":
                    ref(match.get("name"), acl_names, "acl", sscope)
                elif kind in ("prefix_set_ipv4", "prefix_set_ipv6"):
                    ref(match.get("name"), prefix_names, "prefix_list", sscope,
                        family="ipv4" if kind == "prefix_set_ipv4" else "ipv6")
                elif kind == "community":
                    ref(match.get("name"), community_names, "community_list", sscope)
            if stmt.get("unparsed_clauses"):
                emit("ROUTE_MAP_UNPARSED_CLAUSES", sscope, count=len(stmt["unparsed_clauses"]))
            if stmt.get("actions") is None:
                emit("ROUTE_MAP_SET_NOT_OBSERVED", sscope)
        if policy.get("statements") is None:
            emit("POLICY_CONTENT_NOT_OBSERVED", scope)

    for attachment in rows(security, "acl_attachments"):
        scope = f"interface:{attachment.get('interface_name')}:acl:{attachment.get('direction')}"
        ref(attachment.get("acl_name"), acl_names, "acl", scope)
        ref(attachment.get("interface_name"), interface_names, "interface", scope)

    for line in rows(document, "lines"):
        ref(line.get("access_list"), acl_names, "acl", "line:access_list")

    routing = document.get("routing") or {}
    for process in rows(routing, "bgp"):
        base = f"bgp:{process.get('local_as')}"
        peers = rows(process, "neighbors") + rows(process, "peer_groups")
        for af in rows(process, "address_families"):
            peers += rows(af, "peers")
        for peer in peers:
            for direction in ("import_policies", "export_policies"):
                for name in peer.get(direction) or []:
                    ref(name, map_names, "route_map", f"{base}:{peer.get('peer', peer.get('name'))}:{direction}")
    for kind in ("ospf", "bgp", "eigrp"):
        for proc in rows(routing, kind):
            for red in rows(proc, "redistributions"):
                ref(red.get("route_map"), map_names, "route_map", f"{kind}:redistribution")
            for af in rows(proc, "address_families"):
                for red in rows(af, "redistributions"):
                    ref(red.get("route_map"), map_names, "route_map", f"{kind}:af:redistribution")
                for filt in rows(af, "filters"):
                    if filt.get("local_setting") != "removed":
                        choice = {"acl": acl_names, "prefix_list": prefix_names, "route_map": map_names}
                        if filt.get("kind") in choice:
                            ref(filt.get("reference"), choice[filt["kind"]], filt["kind"], f"{kind}:af:filter")
            for filt in rows(proc, "filters"):
                if filt.get("local_setting") != "removed":
                    choice = {"acl": acl_names, "prefix_list": prefix_names, "route_map": map_names}
                    if filt.get("kind") in choice:
                        ref(filt.get("reference"), choice[filt["kind"]], filt["kind"], f"{kind}:filter")

    return {"schema_version": "6nlg.dependency.policies.v1", "cis_verdicts_included": False,
            "partial_config": partial_config, "inventory": {"acls": len(acls), "prefix_lists": len(prefixes),
            "route_maps": len(maps)}, "references": references, "diagnostics": diagnostics,
            "coverage_limits": ["ACL standard/extended is inferred from entry semantics, not an explicit contract type",
            "Effective 'no' and command order are not retained in normalized IR",
            "Raw match/set clauses not captured by the IR cannot be semantically evaluated",
            "Object-group definitions and VTY ACL family are not modeled completely"]}
