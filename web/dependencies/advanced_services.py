"""6NLG phase 3.7: cross-reference checks for advanced services on IR 1.0.0."""
from __future__ import annotations

from collections import Counter
from ipaddress import ip_address


def _rows(obj, key):
    value = obj.get(key) if isinstance(obj, dict) else None
    return [x for x in value if isinstance(x, dict)] if isinstance(value, list) else []


def analyze_advanced_services(document: dict, *, partial_config: bool = True) -> dict:
    if not isinstance(document, dict) or document.get("contract_version") != "1.0.0":
        raise ValueError("Expected teammate router contract 1.0.0")
    interfaces = _rows(document, "interfaces")
    ifaces = {x.get("name") for x in interfaces if x.get("name")}
    vrfs = {x.get("name") for x in _rows(document, "network_instances") if x.get("name")}
    acls = {x.get("name") for x in _rows(document.get("security") or {}, "acls") if x.get("name")}
    nat = document.get("nat") or {}
    qos = document.get("qos") or {}
    vpn = document.get("vpn") or {}
    crypto = vpn.get("crypto") or {}
    pki = document.get("pki") or {}
    multicast = document.get("multicast") or {}
    mpls = document.get("mpls") or {}
    classes = {x.get("name") for x in _rows(qos, "class_maps") if x.get("name")}
    policies = {x.get("name") for x in _rows(qos, "policy_maps") if x.get("name")}
    proposals = {x.get("name") for x in _rows(crypto, "proposals") if x.get("name")}
    profiles = {x.get("name") for x in _rows(crypto, "ipsec_profiles") if x.get("name")}
    trustpoints = {x.get("name") for x in _rows(pki, "trustpoints") if x.get("name")}
    chains = {x.get("name") for x in _rows(pki, "certificate_chains") if x.get("name")}
    diagnostics, refs = [], []

    def warn(code, scope, **kw):
        diagnostics.append({"code": code, "scope": scope, **kw})

    def check(name, allowed, kind, scope):
        if name in (None, ""):
            return
        status = "RESOLVED" if name in allowed else "UNKNOWN" if partial_config else "MISSING"
        entry = {"kind": kind, "name": name, "scope": scope, "status": status}
        refs.append(entry)
        if status != "RESOLVED":
            warn("ADVANCED_REFERENCE_UNRESOLVED", scope, reference=entry)

    def dup(values, code, scope):
        for name, count in Counter(str(v) for v in values if v is not None).items():
            if count > 1:
                warn(code, scope, identity=name, count=count)

    # NAT: pool inventory is deliberately absent from contract 1.0.0.
    rules = _rows(nat, "rules")
    dup([r.get("identifier") for r in rules], "NAT_DUPLICATE_RULE_ID", "nat")
    roles = _rows(nat, "interface_roles")
    for role in roles:
        check(role.get("interface_name"), ifaces, "interface", "nat:interface_role")
    for interface in {r.get("interface_name") for r in roles}:
        role_set = {r.get("role") for r in roles if r.get("interface_name") == interface}
        if len(role_set) > 1:
            warn("NAT_CONTRADICTORY_INTERFACE_ROLE", f"nat:{interface}", roles=sorted(role_set))
    for i, rule in enumerate(rules):
        scope = f"nat:rule:{rule.get('identifier') or i}"
        for key in ("ingress_interface", "egress_interface"):
            check(rule.get(key), ifaces, "interface", scope)
        check(rule.get("network_instance"), vrfs, "vrf", scope)
        check(rule.get("acl_reference"), acls, "acl", scope)
        if rule.get("pool_reference"):
            warn("NAT_POOL_INVENTORY_UNAVAILABLE", scope, pool=rule["pool_reference"])
        if rule.get("type") == "static" and not (rule.get("translated_source") or rule.get("translated_destination")):
            warn("NAT_STATIC_TRANSLATION_NOT_OBSERVED", scope)
        if rule.get("overload") is True and rule.get("type") == "static":
            warn("NAT_OVERLOAD_STATIC_CONTRADICTION", scope)

    # DHCP: only client interface addressing is represented by this IR version.
    dhcp_clients = []
    for interface in interfaces:
        ipv4 = interface.get("ipv4") or {}
        if ipv4.get("assignment_method") == "dhcp":
            dhcp_clients.append(interface.get("name"))
            if ipv4.get("addresses") or ipv4.get("unnumbered_interface"):
                warn("DHCP_CLIENT_ADDRESS_CONTRADICTION", f"interface:{interface.get('name')}")

    dup([x.get("name") for x in _rows(qos, "class_maps")], "QOS_DUPLICATE_CLASS_MAP", "qos")
    dup([x.get("name") for x in _rows(qos, "policy_maps")], "QOS_DUPLICATE_POLICY_MAP", "qos")
    for item in _rows(qos, "class_maps"):
        for match in _rows(item, "matches"):
            if match.get("kind") == "acl":
                check(match.get("value"), acls, "acl", f"qos:class:{item.get('name')}")
    for policy in _rows(qos, "policy_maps"):
        scope = f"qos:policy:{policy.get('name')}"
        dup([x.get("name") for x in _rows(policy, "classes")], "QOS_DUPLICATE_POLICY_CLASS", scope)
        for cls in _rows(policy, "classes"):
            if cls.get("name") != "class-default":
                check(cls.get("name"), classes, "class_map", scope)
            for action in _rows(cls, "actions"):
                if action.get("kind") == "priority_percent" and (not isinstance(action.get("value"), int) or isinstance(action.get("value"), bool) or not 0 <= action["value"] <= 100):
                    warn("QOS_PRIORITY_PERCENT_INVALID", scope, class_name=cls.get("name"))
    for attach in _rows(qos, "attachments"):
        scope = f"qos:attachment:{attach.get('interface_name')}:{attach.get('direction')}"
        check(attach.get("interface_name"), ifaces, "interface", scope)
        check(attach.get("policy_name"), policies, "policy_map", scope)

    ldp = mpls.get("ldp") or {}
    check(ldp.get("router_id_interface"), ifaces, "interface", "mpls:ldp")
    if any(x.get("mpls_enabled") is True for x in interfaces) and not mpls.get("label_protocol"):
        warn("MPLS_LABEL_PROTOCOL_NOT_OBSERVED", "mpls")

    dup([x.get("name") for x in _rows(crypto, "proposals")], "VPN_DUPLICATE_CRYPTO_PROPOSAL", "vpn:crypto")
    dup([x.get("name") for x in _rows(crypto, "ipsec_profiles")], "VPN_DUPLICATE_IPSEC_PROFILE", "vpn:crypto")
    for profile in _rows(crypto, "ipsec_profiles"):
        scope = f"vpn:profile:{profile.get('name')}"
        for proposal in profile.get("proposal_references") or []:
            check(proposal, proposals, "crypto_proposal", scope)
        if profile.get("ike_profile_reference"):
            warn("VPN_IKE_PROFILE_INVENTORY_UNAVAILABLE", scope, name=profile["ike_profile_reference"])
    tunnels = _rows(vpn, "tunnels")
    dup([x.get("identifier") for x in tunnels], "VPN_DUPLICATE_TUNNEL", "vpn")
    for tunnel in tunnels:
        scope = f"vpn:tunnel:{tunnel.get('identifier')}"
        for key in ("tunnel_interface", "local_source_interface"):
            check(tunnel.get(key), ifaces, "interface", scope)
        check(tunnel.get("network_instance"), vrfs, "vrf", scope)
        check(tunnel.get("ipsec_profile_reference"), profiles, "ipsec_profile", scope)
        for proposal in tunnel.get("crypto_proposal_references") or []:
            check(proposal, proposals, "crypto_proposal", scope)
        left, right = tunnel.get("local_endpoint"), tunnel.get("remote_endpoint")
        if left and right:
            try:
                if ip_address(str(left)).version != ip_address(str(right)).version:
                    warn("VPN_ENDPOINT_FAMILY_MISMATCH", scope)
                if left == right:
                    warn("VPN_ENDPOINTS_IDENTICAL", scope)
            except ValueError:
                warn("VPN_ENDPOINT_INVALID", scope)
        if tunnel.get("technology") == "ipsec" and not (tunnel.get("ipsec_profile_reference") or tunnel.get("crypto_proposal_references")):
            warn("VPN_IPSEC_CRYPTO_NOT_OBSERVED", scope)

    dup([x.get("name") for x in _rows(pki, "trustpoints")], "PKI_DUPLICATE_TRUSTPOINT", "pki")
    dup([x.get("name") for x in _rows(pki, "certificate_chains")], "PKI_DUPLICATE_CERTIFICATE_CHAIN", "pki")
    for trust in _rows(pki, "trustpoints"):
        scope = f"pki:trustpoint:{trust.get('name')}"
        if trust.get("keypair_reference"):
            warn("PKI_KEYPAIR_INVENTORY_UNAVAILABLE", scope, name=trust["keypair_reference"])
        if trust.get("revocation_check") in ("crl", "ocsp"):
            warn("PKI_REVOCATION_REACHABILITY_NOT_VERIFIABLE", scope, mode=trust["revocation_check"])
    # A certificate chain name is not automatically the same as its trustpoint.
    for chain in _rows(pki, "certificate_chains"):
        dup([x.get("identifier") for x in _rows(chain, "certificates")], "PKI_DUPLICATE_CERTIFICATE_ID",
            f"pki:chain:{chain.get('name')}")

    for kind in ("bsr_candidates", "rp_candidates"):
        for item in _rows(multicast, kind):
            check(item.get("source_interface"), ifaces, "interface", f"multicast:{kind}")
    for peer in _rows(multicast.get("msdp") or {}, "peers"):
        check(peer.get("connect_source_interface"), ifaces, "interface", "multicast:msdp")
    if multicast.get("routing_enabled") is False and any(x.get("pim_mode") for x in interfaces):
        warn("MULTICAST_PIM_GLOBAL_DISABLED", "multicast")
    if multicast.get("routing_enabled") is False and multicast.get("rendezvous_points"):
        warn("MULTICAST_RP_GLOBAL_DISABLED", "multicast")
    for iface in interfaces:
        if iface.get("pim_mode") and iface.get("admin_enabled") is False:
            warn("MULTICAST_PIM_INTERFACE_SHUTDOWN", f"interface:{iface.get('name')}")

    return {"schema_version": "6nlg.dependency.advanced_services.v1", "cis_verdicts_included": False,
            "partial_config": partial_config, "inventory": {"nat_rules": len(rules), "dhcp_clients": len(dhcp_clients),
                "qos_class_maps": len(classes), "qos_policy_maps": len(policies), "vpn_tunnels": len(tunnels),
                "pki_trustpoints": len(trustpoints), "pki_certificate_chains": len(chains)},
            "references": refs, "diagnostics": diagnostics,
            "coverage_limits": ["DHCP pools, exclusions, relay and server bindings absent from contract 1.0.0",
                "NAT pool declarations and overload binding details absent from contract 1.0.0",
                "IKE profile and PKI keypair declaration inventories are not represented",
                "Remote reachability, runtime operational state and historical no/order cannot be inferred from IR",
                "VPN tunnel technology does not imply mandatory IPsec profile in every supported platform"]}
