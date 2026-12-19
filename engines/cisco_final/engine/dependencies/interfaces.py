"""Phase 3.3: read-only interface, IP, VRF, LAG and tagging dependencies.

This is an IR-level analyzer, not a Cisco syntax validator or CIS audit.
Missing declarations are UNKNOWN for partial configuration extracts.
"""

from __future__ import annotations

from ipaddress import ip_interface
from typing import Any


def _rows(document: dict, field: str) -> list[dict]:
    value = document.get(field)
    return [r for r in value if isinstance(r, dict)] if isinstance(value, list) else []


def _ref(name: Any, names: set[str], partial: bool) -> dict:
    if name is None or name == "":
        return {"name": None, "status": "NOT_CONFIGURED"}
    return {"name": str(name), "status": "RESOLVED" if str(name) in names else
            "UNKNOWN" if partial else "MISSING"}


def analyze_interfaces(document: dict, *, partial_config: bool = True) -> dict:
    """Return separate dependency diagnostics without mutating the source IR."""
    if not isinstance(document, dict) or document.get("contract_version") != "1.0.0":
        raise ValueError("Expected teammate router contract 1.0.0")
    interfaces = _rows(document, "interfaces")
    instances = _rows(document, "network_instances")
    lags = _rows(document, "interface_aggregations")
    names = {r.get("name") for r in interfaces if r.get("name")}
    vrfs = {r.get("name") for r in instances if r.get("name")}
    lag_names = {r.get("name") for r in lags if r.get("name")}
    security = document.get('security') or {}
    acl_names = {r.get('name') for r in _rows(security, 'acls') if r.get('name')}
    diagnostics: list[dict] = []
    output: list[dict] = []
    nets: list[tuple[str, str, object, int]] = []

    def warn(code: str, interface: str, **details: Any) -> None:
        diagnostics.append({"code": code, "interface": interface, **details})

    for interface in interfaces:
        name = str(interface.get("name") or "")
        kind = interface.get("kind")
        parent = interface.get("parent_interface")
        if kind == "subinterface" and not parent and "." in name:
            parent = name.rsplit(".", 1)[0]
        parent_ref = _ref(parent, names, partial_config)
        vrf_ref = _ref(interface.get("vrf"), vrfs, partial_config)
        lag_ref = _ref(interface.get("lag"), lag_names, partial_config)
        for label, ref in (("PARENT_UNRESOLVED", parent_ref),
                           ("VRF_UNRESOLVED", vrf_ref), ("LAG_UNRESOLVED", lag_ref)):
            if ref["status"] in ("UNKNOWN", "MISSING"):
                warn(label, name, reference=ref)
        if kind == "subinterface" and parent_ref["status"] == "NOT_CONFIGURED":
            warn("SUBINTERFACE_PARENT_NOT_SPECIFIED", name)
        enc = interface.get("encapsulation") or {}
        tagging = {"kind": enc.get("kind"), "outer_vlan": enc.get("outer_vlan"),
                   "inner_vlan": enc.get("inner_vlan"),
                   "declaration_status": "NOT_REPRESENTED_IN_IR" if enc.get("outer_vlan") else "NOT_APPLICABLE"}
        if kind == "subinterface" and not enc:
            warn("SUBINTERFACE_ENCAPSULATION_NOT_OBSERVED", name)
        if enc.get("kind") in ("dot1q", "qinq") and not enc.get("outer_vlan"):
            warn("TAGGED_ENCAPSULATION_MISSING_OUTER_VLAN", name)
        if enc.get("kind") == "qinq" and not enc.get("inner_vlan"):
            warn("QINQ_MISSING_INNER_VLAN", name)
        ipv4 = interface.get("ipv4") or {}
        ipv6 = interface.get("ipv6") or {}
        unnumbered = _ref(ipv4.get("unnumbered_interface"), names, partial_config)
        urpf_acl = _ref(interface.get('urpf_acl'), acl_names, partial_config)
        broadcast_acl = _ref(interface.get('directed_broadcast_acl'), acl_names, partial_config)
        for label, ref in (('URPF_ACL_UNRESOLVED', urpf_acl),
                           ('DIRECTED_BROADCAST_ACL_UNRESOLVED', broadcast_acl)):
            if ref['status'] in ('UNKNOWN', 'MISSING'):
                warn(label, name, reference=ref)
        if unnumbered["status"] in ("UNKNOWN", "MISSING"):
            warn("UNNUMBERED_SOURCE_UNRESOLVED", name, reference=unnumbered)
        if unnumbered["name"] == name:
            warn("UNNUMBERED_SELF_REFERENCE", name)
        addresses: dict[str, list[dict]] = {"ipv4": [], "ipv6": []}
        for family, block in (("ipv4", ipv4), ("ipv6", ipv6)):
            for address in block.get("addresses") or []:
                try:
                    ip = ip_interface(f"{address['address']}/{address['prefix_length']}")
                    if ip.version != (4 if family == "ipv4" else 6):
                        raise ValueError("wrong family")
                except (ValueError, KeyError, TypeError) as exc:
                    warn("INVALID_IP_ADDRESS", name, family=family, value=address, reason=str(exc))
                    continue
                item = {"address": str(ip.ip), "prefix_length": ip.network.prefixlen,
                        "network": str(ip.network)}
                if family == "ipv4":
                    item["secondary"] = address.get("secondary")
                addresses[family].append(item)
                nets.append((name, str(interface.get("vrf") or "default"), ip.network, ip.version))
        if ipv4.get("assignment_method") == "unnumbered" and unnumbered["status"] == "NOT_CONFIGURED":
            warn("UNNUMBERED_SOURCE_NOT_SPECIFIED", name)
        output.append({"name": name, "kind": kind, "parent": parent_ref, "vrf": vrf_ref,
                       "lag": lag_ref, "encapsulation": tagging,
                       "admin_enabled": interface.get("admin_enabled"),
                       "ipv4_method": ipv4.get("assignment_method"),
                       "unnumbered_source": unnumbered, "addresses": addresses,
                       "ipv6_enabled": ipv6.get("enabled")})
        output[-1]['security_controls'] = {
            'proxy_arp': interface.get('proxy_arp'),
            'redirects': interface.get('redirects'),
            'directed_broadcast_enabled': interface.get('directed_broadcast_enabled'),
            'directed_broadcast_acl': broadcast_acl,
            'urpf_enabled': interface.get('urpf_enabled'),
            'urpf_mode': interface.get('urpf_mode'),
            'urpf_acl': urpf_acl,
            'urpf_allow_default': interface.get('urpf_allow_default'),
            'urpf_allow_self_ping': interface.get('urpf_allow_self_ping')}

    # The overlap check is an observation, not necessarily an invalid configuration:
    # shared subnets on different interfaces can be intentional in some topologies.
    for i, (left_name, left_vrf, left_net, family) in enumerate(nets):
        for right_name, right_vrf, right_net, right_family in nets[i + 1:]:
            if (left_name != right_name and left_vrf == right_vrf and family == right_family
                    and left_net.overlaps(right_net)):
                warn("OVERLAPPING_IP_PREFIX", left_name, other_interface=right_name,
                     family=f"ipv{family}", vrf=left_vrf,
                     networks=[str(left_net), str(right_net)], severity="INFO")

    for lag in lags:
        for member in lag.get("members") or []:
            reference = _ref(member, names, partial_config)
            if reference["status"] in ("UNKNOWN", "MISSING"):
                warn("LAG_MEMBER_UNRESOLVED", str(lag.get("name")), reference=reference)

    return {"schema_version": "6nlg.dependency.interfaces.v1",
            "cis_verdicts_included": False, "partial_config": partial_config,
            "interfaces": output, "network_instances": [r.get("name") for r in instances],
            "lag_names": [r.get("name") for r in lags], "diagnostics": diagnostics,
            "coverage_limits": ["VLAN declaration inventory and switchport access/trunk mode are absent from router contract 1.0.0",
                                "Raw command ordering and deletion history cannot be reconstructed from final IR"]}
