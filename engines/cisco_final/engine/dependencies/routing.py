"""Phase 3.4: read-only routing dependency analysis of teammate IR v1.0.0.

No Cisco configuration changes and no CIS verdicts are produced here.
"""
from __future__ import annotations

from collections import Counter
from ipaddress import ip_address, ip_network
from typing import Any


def _rows(obj: dict, key: str) -> list[dict]:
    val = obj.get(key) if isinstance(obj, dict) else None
    return [x for x in val if isinstance(x, dict)] if isinstance(val, list) else []


def _ref(value: Any, names: set[str], partial: bool) -> dict:
    if value is None or value == "":
        return {"name": None, "status": "NOT_CONFIGURED"}
    name = str(value)
    return {"name": name, "status": "RESOLVED" if name in names else "UNKNOWN" if partial else "MISSING"}


def analyze_routing(document: dict, *, partial_config: bool = True) -> dict:
    """Resolve routing relationships, reporting missing/unknown refs and contradictions."""
    if not isinstance(document, dict) or document.get("contract_version") != "1.0.0":
        raise ValueError("Expected teammate router contract 1.0.0")
    routing = document.get("routing") or {}
    policies = document.get("routing_policies") or {}
    names = {x["name"] for x in _rows(document, "interfaces") if x.get("name")}
    vrfs = {x["name"] for x in _rows(document, "network_instances") if x.get("name")}
    maps = {x["name"] for x in _rows(policies, "route_maps") if x.get("name")}
    prefixes = {x["name"] for x in _rows(policies, "prefix_lists") if x.get("name")}
    acls = {x["name"] for x in _rows(document.get("security") or {}, "acls") if x.get("name")}
    communities = {x["name"] for x in _rows(policies, "community_lists") if x.get("name")}
    output: dict[str, Any] = {"ospf": [], "eigrp": [], "bgp": [], "static_routes": [], "policy_matches": []}
    diagnostics: list[dict] = []

    def check(value: Any, allowed: set[str], code: str, scope: str) -> dict:
        ref = _ref(value, allowed, partial_config)
        if ref["status"] in ("MISSING", "UNKNOWN"):
            diagnostics.append({"code": code, "scope": scope, "reference": ref})
        return ref

    def duplicates(values: list[Any], scope: str, code: str) -> None:
        for value, count in Counter(str(v) for v in values).items():
            if count > 1:
                diagnostics.append({"code": code, "scope": scope, "identity": value, "count": count})

    def interface_refs(settings: list[dict], scope: str, label: str = "interface") -> list[dict]:
        return [check(s.get(label), names, "ROUTING_INTERFACE_UNRESOLVED", scope)
                for s in settings if s.get(label) not in (None, "default")]

    ospf_keys = {(str(p.get("identifier")), p.get("version"), p.get("network_instance"))
                 for p in _rows(routing, "ospf")}
    bgp_as = {str(p.get("local_as")) for p in _rows(routing, "bgp")}
    eigrp_as = {str(af.get("autonomous_system")) for p in _rows(routing, "eigrp")
                for af in ([p] if p.get("mode") == "classic" else _rows(p, "address_families"))
                if af.get("autonomous_system") is not None}

    for p in _rows(routing, "ospf"):
        scope = f"ospf:{p.get('identifier')}:{p.get('version')}:{p.get('network_instance') or 'default'}"
        declared_areas = {str(a["area_id"]) for a in _rows(p, "areas") if a.get("area_id") is not None}
        refs = []
        for item in _rows(p, "network_statements"):
            refs.append(check(item.get("area"), declared_areas, "OSPF_AREA_UNRESOLVED", scope))
        for area in _rows(p, "areas"):
            for iface in area.get("interfaces") or []:
                interface_refs([{"interface": iface}], scope)
        for iface in p.get("passive_interfaces") or []:
            interface_refs([{"interface": iface}], scope)
        for iface in p.get("non_passive_interfaces") or []:
            interface_refs([{"interface": iface}], scope)
        interface_refs(_rows(p, "interface_settings"), scope)
        for iface in _rows(document, "interfaces"):
            for bind in _rows(iface, "ospf_bindings"):
                if str(bind.get("process")) == str(p.get("identifier")) and bind.get("version") == p.get("version"):
                    check(bind.get("area"), declared_areas, "OSPF_AREA_UNRESOLVED", f"interface:{iface.get('name')}")
        shared = set(p.get("passive_interfaces") or []) & set(p.get("non_passive_interfaces") or [])
        if shared:
            diagnostics.append({"code": "OSPF_PASSIVE_CONTRADICTION", "scope": scope, "interfaces": sorted(shared)})
        output["ospf"].append({"scope": scope, "identifier": p.get("identifier"),
                               "version": p.get("version"), "vrf": check(p.get("network_instance"), vrfs, "VRF_UNRESOLVED", scope),
                               "areas": sorted(declared_areas), "network_area_refs": refs})
    duplicates([(p.get("identifier"), p.get("version"), p.get("network_instance")) for p in _rows(routing, "ospf")],
               "ospf", "DUPLICATE_OSPF_PROCESS")
    for iface in _rows(document, "interfaces"):
        for bind in _rows(iface, "ospf_bindings"):
            identity = (str(bind.get("process")), bind.get("version"))
            if not any((process, version) == identity for process, version, _ in ospf_keys):
                diagnostics.append({"code": "OSPF_PROCESS_UNRESOLVED", "scope": f"interface:{iface.get('name')}",
                                    "process": identity[0], "version": identity[1],
                                    "status": "UNKNOWN" if partial_config else "MISSING"})

    def eigrp_scope_checks(data: dict, scope: str) -> dict:
        irefs = interface_refs(_rows(data, "interface_settings"), scope)
        irefs += interface_refs(_rows(data, "neighbors"), scope)
        for item in _rows(data, "passive_interfaces"):
            interface_refs([item], scope)
        for item in _rows(data, "filters"):
            if item.get("local_setting") == "removed":
                continue
            kind = item.get("kind")
            available = {"route_map": maps, "prefix_list": prefixes, "acl": acls}.get(kind, set())
            check(item.get("reference"), available, "EIGRP_FILTER_UNRESOLVED", scope)
            interface_refs([item], scope)
        for item in _rows(data, "redistributions"):
            check(item.get("route_map"), maps, "ROUTE_MAP_UNRESOLVED", scope)
            source = str(item.get("process")) if item.get("process") is not None else None
            family = item.get("protocol")
            available = {"ospf": {k[0] for k in ospf_keys}, "bgp": bgp_as, "eigrp": eigrp_as}.get(family)
            if source is not None and available is not None:
                check(source, available, "REDISTRIBUTION_SOURCE_UNRESOLVED", scope)
        for item in _rows(data, "interface_settings"):
            for summary in _rows(item, "summaries"):
                check(summary.get("leak_map"), maps, "ROUTE_MAP_UNRESOLVED", scope)
        return {"interface_refs": irefs}

    for p in _rows(routing, "eigrp"):
        scope = f"eigrp:{p.get('mode')}:{p.get('name') or p.get('autonomous_system')}"
        scopes = []
        if p.get("mode") == "named":
            for af in _rows(p, "address_families"):
                key = f"{scope}:{af.get('afi')}:{af.get('autonomous_system')}:{af.get('network_instance') or 'default'}"
                refs = eigrp_scope_checks(af, key)
                refs.update({"afi": af.get("afi"), "as": af.get("autonomous_system"),
                             "vrf": check(af.get("network_instance"), vrfs, "VRF_UNRESOLVED", key)})
                scopes.append(refs)
            duplicates([(a.get("afi"), a.get("autonomous_system"), a.get("network_instance"))
                        for a in _rows(p, "address_families")], scope, "DUPLICATE_EIGRP_AF")
        else:
            scopes.append({"afi": p.get("afi"), "as": p.get("autonomous_system"), **eigrp_scope_checks(p, scope)})
        output["eigrp"].append({"scope": scope, "mode": p.get("mode"), "address_families": scopes})
    for i in _rows(routing, "eigrp_interfaces"):
        interface_refs([i], "eigrp:classic-interface")
        if str(i.get("autonomous_system")) not in eigrp_as:
            check(str(i.get("autonomous_system")), eigrp_as, "EIGRP_AS_UNRESOLVED", "eigrp:classic-interface")
        check(i.get("network_instance"), vrfs, "VRF_UNRESOLVED", "eigrp:classic-interface")

    def peer_checks(peer: dict, scope: str, group_names: set[str]) -> dict:
        group_ref = check(peer.get("inherited_group"), group_names, "BGP_PEER_GROUP_UNRESOLVED", scope)
        update = peer.get("update_source")
        # An update-source may be a literal IP address, not an interface.
        if update:
            try:
                ip_address(str(update))
            except ValueError:
                check(update, names, "BGP_UPDATE_SOURCE_UNRESOLVED", scope)
        for direction in ("import_policies", "export_policies"):
            for policy in peer.get(direction) or []:
                check(policy, maps, "ROUTE_MAP_UNRESOLVED", f"{scope}:{direction}")
        if peer.get("kind", "neighbor") == "neighbor" and peer.get("remote_as") is None and not peer.get("inherited_group"):
            diagnostics.append({"code": "BGP_REMOTE_AS_NOT_OBSERVED", "scope": scope})
        return {"peer": peer.get("peer"), "remote_as": peer.get("remote_as"), "inherited_group": group_ref}

    for p in _rows(routing, "bgp"):
        scope = f"bgp:{p.get('local_as')}:{p.get('network_instance') or 'default'}"
        groups = {g.get("name") for g in _rows(p, "peer_groups") if g.get("name")}
        peer_refs = [peer_checks(x, scope, groups) for x in _rows(p, "neighbors")]
        for g in _rows(p, "peer_groups"):
            peer_checks(g, f"{scope}:group:{g.get('name')}", groups)
        afs = []
        for af in _rows(p, "address_families"):
            af_scope = f"{scope}:{af.get('afi')}:{af.get('safi') or 'default'}"
            afs.append({"afi": af.get("afi"), "safi": af.get("safi"),
                        "vrf": check(af.get("network_instance"), vrfs, "VRF_UNRESOLVED", af_scope),
                        "peers": [peer_checks(x, af_scope, groups) for x in _rows(af, "peers")]})
        duplicates([x.get("peer") for x in _rows(p, "neighbors")], scope, "DUPLICATE_BGP_NEIGHBOR")
        duplicates([x.get("name") for x in _rows(p, "peer_groups")], scope, "DUPLICATE_BGP_PEER_GROUP")
        output["bgp"].append({"scope": scope, "local_as": p.get("local_as"),
                              "vrf": check(p.get("network_instance"), vrfs, "VRF_UNRESOLVED", scope),
                              "neighbors": peer_refs, "address_families": afs})

    for index, route in enumerate(_rows(routing, "static_routes")):
        scope = f"static_route:{index}"
        nexthop = route.get("next_hop")
        interface = route.get("outgoing_interface")
        if isinstance(nexthop, dict):
            interface = interface or nexthop.get("interface")
        elif nexthop is not None:
            try:
                destination = ip_network(str(route.get("destination")), strict=False)
                if ip_address(str(nexthop)).version != destination.version:
                    diagnostics.append({"code": "STATIC_NEXTHOP_FAMILY_MISMATCH", "scope": scope})
            except ValueError:
                diagnostics.append({"code": "STATIC_ADDRESS_INVALID", "scope": scope})
        if nexthop is None and not interface:
            diagnostics.append({"code": "STATIC_NEXTHOP_MISSING", "scope": scope})
        output["static_routes"].append({"destination": route.get("destination"),
                                        "next_hop": nexthop, "interface": check(interface, names, "ROUTING_INTERFACE_UNRESOLVED", scope),
                                        "vrf": check(route.get("network_instance"), vrfs, "VRF_UNRESOLVED", scope)})

    for policy in _rows(policies, "route_maps"):
        scope = f"route_map:{policy.get('name')}"
        for stmt in _rows(policy, "statements"):
            for match in _rows(stmt, "matches"):
                kind = match.get("kind")
                available = {"acl": acls, "prefix_set_ipv4": prefixes,
                             "prefix_set_ipv6": prefixes, "community": communities}.get(kind)
                if available is not None:
                    ref = check(match.get("name"), available, "POLICY_MATCH_UNRESOLVED", scope)
                    output["policy_matches"].append({"route_map": policy.get("name"), "kind": kind, "reference": ref})
        duplicates([s.get("identifier") for s in _rows(policy, "statements")], scope, "DUPLICATE_ROUTE_MAP_STATEMENT")

    return {"schema_version": "6nlg.dependency.routing.v1", "cis_verdicts_included": False,
            "partial_config": partial_config, **output, "diagnostics": diagnostics,
            "coverage_limits": ["Final IR does not retain ordered raw command overrides/deletions",
                                "An unmatched OSPF area may be omitted by a partial IR; no implicit area creation is assumed",
                                "Policy names are matched to represented route-maps; non-route-map native policies require a richer IR"]}
