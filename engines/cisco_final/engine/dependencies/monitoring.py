"""Phase 3.4 — Non-mutating SYSLOG, NTP and SNMP dependency report.

This consumes the teammate's normalized contract v1.0.0. Findings are not
CIS PASS/FAIL and missing declarations may be omitted by partial configs.
"""
from __future__ import annotations

from collections import Counter
from ipaddress import ip_address
from typing import Any


def _entries(obj: dict, key: str) -> list[dict]:
    value = obj.get(key) if isinstance(obj, dict) else None
    return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []


def _ref(value: Any, known: set[str], partial: bool) -> dict:
    if not value:
        return {"name": None, "status": "NOT_CONFIGURED"}
    value = str(value)
    return {"name": value, "status": "RESOLVED" if value in known else
            "UNKNOWN" if partial else "MISSING"}


def analyze_monitoring(document: dict, *, partial_config: bool = True) -> dict:
    if not isinstance(document, dict) or document.get("contract_version") != "1.0.0":
        raise ValueError("Expected teammate router contract v1.0.0")
    system = document.get("system") or {}
    ntp = system.get("ntp") or {}
    logging = system.get("logging") or {}
    snmp = system.get("snmp") or {}
    interface_names = {str(x["name"]) for x in _entries(document, "interfaces") if x.get("name")}
    vrf_names = {str(x["name"]) for x in _entries(document, "network_instances") if x.get("name")}
    acl_names = {str(x["name"]) for x in _entries(document.get("security") or {}, "acls") if x.get("name")}
    diagnostics: list[dict] = []

    def resolve(name: Any, known: set[str], kind: str, scope: str) -> dict:
        ref = _ref(name, known, partial_config)
        if ref["status"] in ("UNKNOWN", "MISSING"):
            diagnostics.append({"code": f"{kind}_UNRESOLVED", "scope": scope, "reference": ref})
        return ref

    def endpoint(value: Any, scope: str) -> dict:
        # DNS names are valid endpoints, not missing references to IR objects.
        if not value:
            diagnostics.append({"code": "ENDPOINT_NOT_SPECIFIED", "scope": scope})
            return {"value": None, "kind": "unknown"}
        try:
            ip_address(str(value))
            kind = "ip"
        except ValueError:
            kind = "hostname"
        return {"value": str(value), "kind": kind}

    log_source = resolve(logging.get("source_interface"), interface_names, "INTERFACE", "syslog:source")
    destinations = []
    for index, item in enumerate(_entries(logging, "destinations")):
        scope = f"syslog:destination:{index}"
        destinations.append({"endpoint": endpoint(item.get("address"), scope),
                             "port": item.get("port"), "transport": item.get("transport"),
                             "severity": item.get("severity")})
        if item.get("transport") == "tls" and item.get("port") is None:
            diagnostics.append({"code": "SYSLOG_TLS_PORT_UNSPECIFIED", "scope": scope,
                                "severity": "INFO"})
    # Identical address/port/transport entries may be intentionally redundant;
    # report them as observation rather than correctness failure.
    counts = Counter((x["endpoint"]["value"], x["port"], x["transport"]) for x in destinations)
    for identity, number in counts.items():
        if identity[0] and number > 1:
            diagnostics.append({"code": "SYSLOG_DUPLICATE_DESTINATION", "scope": "syslog",
                                "identity": identity, "count": number, "severity": "INFO"})

    ntp_source = resolve(ntp.get("source_interface"), interface_names, "INTERFACE", "ntp:source")
    declared_key_ids = {k['key_id'] for k in _entries(ntp, 'authentication_keys') if isinstance(k.get('key_id'), int)}
    trusted_key_ids = {i for i in (ntp.get('trusted_key_ids') or []) if isinstance(i, int)}
    ntp_servers = []
    for index, item in enumerate(_entries(ntp, "servers")):
        scope = f"ntp:server:{index}"
        server_source = resolve(item.get("source_interface"), interface_names, "INTERFACE", f"{scope}:source")
        vrf = resolve(item.get("network_instance"), vrf_names, "VRF", scope)
        key_id = item.get('authentication_key_id')
        key_ref = {"key_id": key_id, "status": "NOT_CONFIGURED" if key_id is None else
                   "RESOLVED" if key_id in declared_key_ids else "UNKNOWN" if partial_config else "MISSING"}
        if key_ref['status'] in ('UNKNOWN', 'MISSING'):
            diagnostics.append({"code": "NTP_KEY_UNRESOLVED", "scope": scope, "reference": key_ref})
        if key_id is not None and key_id in declared_key_ids and key_id not in trusted_key_ids:
            diagnostics.append({"code": "NTP_KEY_NOT_TRUSTED", "scope": scope, "key_id": key_id, "severity": "INFO"})
        ntp_servers.append({"endpoint": endpoint(item.get("address"), scope), "source_interface": server_source,
                            "vrf": vrf, "prefer": item.get("prefer"),
                            "association_type": item.get("association_type"), "authentication_key": key_ref})
    if ntp.get("enabled") is False and ntp_servers:
        diagnostics.append({"code": "NTP_SERVERS_WHILE_DISABLED", "scope": "ntp",
                            "severity": "INFO"})

    communities = []
    for index, item in enumerate(_entries(snmp, "communities")):
        scope = f"snmp:community:{index}"
        communities.append({"identifier_redacted": item.get("identifier_redacted"),
                            "weak_default_name": item.get("weak_default_name"),
                            "access": item.get("access"),
                            "acl": resolve(item.get("access_list"), acl_names, "ACL", scope)})
    group_names = {g['name'] for g in _entries(snmp, 'groups') if g.get('name')}
    groups = _entries(snmp, 'groups')
    hosts = _entries(snmp, 'hosts')
    users = []
    for item in _entries(snmp, "users"):
        group_name = item.get('group_reference')
        users.append({"username": item.get("username"), "version": item.get("version"),
                      "group": {"name": group_name,
                                "status": "NOT_CONFIGURED" if not group_name else
                                          "RESOLVED" if group_name in group_names else
                                          "UNKNOWN" if partial_config else "MISSING"},
                      "authentication_secret_configured": item.get("authentication_secret_configured"),
                      "privacy_secret_configured": item.get("privacy_secret_configured")})
    versions = snmp.get("versions") or []
    for user in users:
        if user["version"] and versions and user["version"] not in versions:
            diagnostics.append({"code": "SNMP_VERSION_INCONSISTENCY", "scope": f"snmp:user:{user['username']}",
                                "version": user["version"], "severity": "INFO"})

    return {"schema_version": "6nlg.dependency.monitoring.v1",
            "cis_verdicts_included": False, "partial_config": partial_config,
            "syslog": {"enabled": logging.get('enabled'),
                       "buffered_enabled": logging.get('buffered_enabled'),
                       "buffer_size_bytes": logging.get('buffer_size_bytes'),
                       "buffer_severity": logging.get('buffer_severity'),
                       "console_logging": logging.get('console_logging'),
                       "console_severity": logging.get('console_severity'),
                       "source_interface": log_source, "destinations": destinations,
                       "trap_severity": logging.get("trap_severity")},
            "ntp": {"enabled": ntp.get("enabled"), "source_interface": ntp_source,
                    "authentication_enabled": ntp.get("authentication_enabled"),
                    "authentication_keys": _entries(ntp, 'authentication_keys'),
                    "trusted_key_ids": sorted(trusted_key_ids), "servers": ntp_servers},
            "snmp": {"enabled": snmp.get("enabled"), "versions": versions,
                     "communities": communities, "users": users, "groups": groups,
                     "hosts": hosts, "snmp_traps_enabled": snmp.get('snmp_traps_enabled')},
            "diagnostics": diagnostics,
            "coverage_limits": ["SNMPv3 user authentication/privacy syntax, informs and views are not yet fully represented",
                                "NTP trusted key ranges and negated key declarations require additional handling",
                                "Syslog transport TLS certificate/PKI binding is not represented",
                                "Ordered no-command overrides cannot be reconstructed from normalized IR"]}
