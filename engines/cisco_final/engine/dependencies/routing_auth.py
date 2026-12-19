"""Phase 3.5 extension: OSPF/EIGRP/BGP auth and redistribution dependencies.

Complements routing.py, preserves IR, and never issues CIS verdicts.
"""
from __future__ import annotations

from typing import Any

from dependencies.routing import analyze_routing


def _rows(parent: dict, field: str) -> list[dict]:
    value = parent.get(field) if isinstance(parent, dict) else None
    return [row for row in value if isinstance(row, dict)] if isinstance(value, list) else []


def analyze_routing_extended(document: dict, *, partial_config: bool = True) -> dict:
    result = analyze_routing(document, partial_config=partial_config)
    routing = document.get("routing") or {}
    instances = {str(x["name"]) for x in _rows(document, "network_instances") if x.get("name")}
    interfaces = {str(x["name"]) for x in _rows(document, "interfaces") if x.get("name")}
    chains = {str(x["name"]) for x in _rows(routing, "key_chains") if x.get("name")}
    policies = document.get("routing_policies") or {}
    route_maps = {str(x["name"]) for x in _rows(policies, "route_maps") if x.get("name")}
    processes = {
        "ospf": {str(p.get("identifier")) for p in _rows(routing, "ospf") if p.get("version") == 2},
        "ospfv3": {str(p.get("identifier")) for p in _rows(routing, "ospf") if p.get("version") == 3},
        "bgp": {str(p.get("local_as")) for p in _rows(routing, "bgp")},
        "isis": {str(p.get("identifier")) for p in _rows(routing, "isis") if p.get("identifier") is not None},
        "rip": {str(p.get("identifier")) for p in _rows(routing, "rip") if p.get("identifier") is not None},
    }
    eigrp_as: set[str] = set()
    for p in _rows(routing, "eigrp"):
        for entry in ([p] if p.get("mode") == "classic" else _rows(p, "address_families")):
            if entry.get("autonomous_system") is not None:
                eigrp_as.add(str(entry["autonomous_system"]))
    processes["eigrp"] = eigrp_as
    auth: list[dict] = []
    redistribution: list[dict] = []
    diagnostics: list[dict] = []

    def reference(value: Any, known: set[str], scope: str, code: str) -> dict:
        if value is None or value == "":
            return {"name": None, "status": "NOT_CONFIGURED"}
        name = str(value)
        status = "RESOLVED" if name in known else "UNKNOWN" if partial_config else "MISSING"
        ref = {"name": name, "status": status}
        if status != "RESOLVED":
            diagnostics.append({"code": code, "scope": scope, "reference": ref})
        return ref

    def check_auth(value: Any, scope: str, protocol: str) -> None:
        if not isinstance(value, dict):
            return
        mode = value.get("mode_setting") or value.get("local_setting")
        chain_setting = value.get("key_chain_setting")
        # A removed/negated setting is retained as evidence, but no longer a live dependency.
        active = mode != "removed" and chain_setting != "removed"
        chain_name = value.get("key_chain_reference") or value.get("key_reference")
        chain = reference(chain_name, chains, scope, "KEY_CHAIN_UNRESOLVED") if active else {
            "name": chain_name, "status": "REMOVED"}
        keys = [key for key in _rows(value, "keys") if key.get("local_setting") != "removed"]
        if active and value.get("method") in ("key_chain", "md5", "hmac-sha-256", "tcp_md5", "tcp_ao") and not chain_name and not keys and value.get("secret_configured") is not True:
            diagnostics.append({"code": "AUTH_MATERIAL_NOT_OBSERVED", "scope": scope, "severity": "INFO"})
        if active and value.get("method") in ("plaintext", "message_digest", "hmac") and value.get("secret_configured") is False and not keys:
            diagnostics.append({"code": "AUTH_SECRET_NOT_CONFIGURED", "scope": scope})
        auth.append({"scope": scope, "protocol": protocol, "method": value.get("method"),
                     "active": active, "key_chain": chain, "key_count": len(keys),
                     "removed_key_chain_reference": value.get("removed_key_chain_reference"),
                     "secret_configured": value.get("secret_configured")})

    def check_redist(item: dict, scope: str) -> None:
        proto = item.get("protocol")
        source = item.get("process")
        active = processes.get(proto)
        source_ref = reference(source, active, scope, "REDISTRIBUTION_SOURCE_UNRESOLVED") if active is not None and source is not None else {
            "name": source, "status": "NOT_APPLICABLE" if proto in ("connected", "static") else "NOT_OBSERVED"}
        if active is not None and source is None:
            diagnostics.append({"code": "REDISTRIBUTION_PROCESS_UNSPECIFIED", "scope": scope,
                                "protocol": proto, "severity": "INFO"})
        rmap = reference(item.get("route_map"), route_maps, scope, "ROUTE_MAP_UNRESOLVED")
        vrf = reference(item.get("network_instance"), instances, scope, "VRF_UNRESOLVED")
        redistribution.append({"scope": scope, "source_protocol": proto,
                               "source_process": source_ref, "route_map": rmap, "vrf": vrf,
                               "afi": item.get("afi"), "safi": item.get("safi")})

    for proc in _rows(routing, "ospf"):
        protocol = "ospfv3" if proc.get("version") == 3 else "ospf"
        scope = f"{protocol}:{proc.get('identifier')}:{proc.get('network_instance') or 'default'}"
        for area in _rows(proc, "areas"):
            check_auth(area.get("authentication"), f"{scope}:area:{area.get('area_id')}", protocol)
        for item in _rows(proc, "interface_settings"):
            check_auth(item.get("authentication"), f"{scope}:interface:{item.get('interface')}", protocol)
        for item in _rows(proc, "virtual_links"):
            check_auth(item.get("authentication"), f"{scope}:virtual_link:{item.get('peer_router_id')}", protocol)
        for index, item in enumerate(_rows(proc, "redistributions")):
            check_redist(item, f"{scope}:redistribution:{index}")

    for item in _rows(routing, "interface_authentication"):
        if item.get("protocol") == "ospf":
            scope = f"ospf:interface_auth:{item.get('interface')}"
            reference(item.get("interface"), interfaces, scope, "ROUTING_INTERFACE_UNRESOLVED")
            reference(item.get("network_instance"), instances, scope, "VRF_UNRESOLVED")
            check_auth(item.get("authentication"), scope, "ospf")

    for proc in _rows(routing, "eigrp"):
        scope = f"eigrp:{proc.get('mode')}:{proc.get('name') or proc.get('autonomous_system')}"
        families = [proc] if proc.get("mode") == "classic" else _rows(proc, "address_families")
        for af in families:
            af_scope = f"{scope}:{af.get('afi')}:{af.get('autonomous_system')}"
            for item in _rows(af, "interface_settings"):
                check_auth(item.get("authentication"), f"{af_scope}:interface:{item.get('interface')}", "eigrp")
            for index, item in enumerate(_rows(af, "redistributions")):
                check_redist(item, f"{af_scope}:redistribution:{index}")
            for item in _rows(af, "topologies"):
                top = f"{af_scope}:topology:{item.get('name')}"
                for iface in _rows(item, "interface_settings"):
                    check_auth(iface.get("authentication"), f"{top}:interface:{iface.get('interface')}", "eigrp")
                for index, red in enumerate(_rows(item, "redistributions")):
                    check_redist(red, f"{top}:redistribution:{index}")
    for item in _rows(routing, "eigrp_interfaces"):
        check_auth(item.get("authentication"), f"eigrp:classic_interface:{item.get('interface')}", "eigrp")

    for proc in _rows(routing, "bgp"):
        scope = f"bgp:{proc.get('local_as')}:{proc.get('network_instance') or 'default'}"
        for peer in _rows(proc, "neighbors"):
            check_auth(peer.get("authentication"), f"{scope}:neighbor:{peer.get('peer')}", "bgp")
        for peer in _rows(proc, "peer_groups"):
            check_auth(peer.get("authentication"), f"{scope}:group:{peer.get('name')}", "bgp")
        for af in _rows(proc, "address_families"):
            for peer in _rows(af, "peers"):
                check_auth(peer.get("authentication"), f"{scope}:af:{af.get('afi')}:{peer.get('peer')}", "bgp")
        for index, item in enumerate(_rows(proc, "redistributions")):
            check_redist(item, f"{scope}:redistribution:{index}")

    result["schema_version"] = "6nlg.dependency.routing_extended.v1"
    result["routing_authentication"] = auth
    result["redistribution_dependencies"] = redistribution
    result["diagnostics"] += diagnostics
    result["coverage_limits"].extend([
        "Effective security of routing adjacencies cannot be proven without neighbor operational state",
        "Removed authentications are recorded, not treated as live key-chain references",
        "Peer-group inheritance is not expanded into effective BGP authentication per neighbor",
    ])
    return result
