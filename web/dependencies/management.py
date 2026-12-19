"""Phase 3.2 — AAA, SSH, management lines and ACL dependency resolution.

Never interprets a dependency result as a CIS PASS/FAIL and never edits the
canonical normalized router contract. Unknown means missing information,
not a proof of an absent running configuration.
"""

from __future__ import annotations

from copy import deepcopy
import re
from typing import Any


VTY_NAME = re.compile(r"^vty\s+(\d+)(?:\s+(\d+))?$", re.I)
MAX_VTY_INDEX = 4095


def _entries(document: dict, *path: str) -> list[dict]:
    value: Any = document
    for key in path:
        if not isinstance(value, dict):
            return []
        value = value.get(key)
    return value if isinstance(value, list) else []


def _object(document: dict, *path: str) -> dict:
    value: Any = document
    for key in path:
        if not isinstance(value, dict):
            return {}
        value = value.get(key)
    return value if isinstance(value, dict) else {}


def _vty_range(name: str) -> range | None:
    found = VTY_NAME.fullmatch(str(name).strip())
    if not found:
        return None
    first = int(found.group(1))
    last = int(found.group(2) or first)
    if first > last or last > MAX_VTY_INDEX:
        return None
    return range(first, last + 1)


def _reference(name: Any, available: set[str], *, partial: bool) -> dict:
    if not name:
        return {"name": None, "status": "NOT_CONFIGURED"}
    return {"name": str(name), "status": ("RESOLVED" if str(name) in available else
            "UNKNOWN" if partial else "MISSING")}


def _method_dependencies(aaa: dict, partial: bool) -> list[dict]:
    groups = {row.get("name") for row in aaa.get("server_groups") or [] if row.get("name")}
    output = []
    for category in ("authentication", "authorization", "accounting"):
        for entry in aaa.get(category + "_method_lists") or []:
            refs = []
            for method in entry.get("methods") or []:
                if method.get("method") == "group":
                    name = method.get("group_reference")
                    if name:
                        refs.append(_reference(name, groups, partial=partial))
                    elif method.get("group_protocol"):
                        # 'group radius' and 'group tacacs+' are protocol selectors,
                        # not references to a named AAA group.
                        refs.append({"name": None, "protocol": method["group_protocol"],
                                     "status": "PROTOCOL_SELECTOR"})
            output.append({"category": category, "service": entry.get("service"),
                           "name": entry.get("name"), "setting": entry.get("local_setting"),
                           "groups": refs})
    return output


def _server_group_dependencies(aaa: dict, partial: bool) -> list[dict]:
    servers = {(row.get("protocol"), row.get("name")) for row in aaa.get("servers") or []}
    result = []
    for group in aaa.get("server_groups") or []:
        protocol = group.get("protocol")
        members = []
        for ref in group.get("servers") or []:
            name = ref.get("name")
            matched = (protocol, name) in servers
            members.append({"name": name, "status": "RESOLVED" if matched else
                            "UNKNOWN" if partial else "MISSING"})
        result.append({"name": group.get("name"), "protocol": protocol, "servers": members})
    return result


def _vty_view(lines: list[dict], acl_names: set[str], method_lists: set[str],
              aaa_enabled: bool | None, user_count: int, partial: bool) -> tuple[list[dict], list[dict]]:
    """Overlay later VTY blocks onto earlier VTY indexes, field by field.

    The normalized lines are ordered by source declarations. Only explicitly
    configured (non-null) attributes override prior values; [] is explicit.
    """
    effective: dict[int, dict] = {}
    warnings = []
    fields = ("allowed_transports", "transport_input_removed", "idle_timeout_seconds", "access_list", "authentication",
              "logging_synchronous", "privilege_level", "stopbits", "screen_length",
              "preferred_transports")
    for block_index, block in enumerate(lines):
        name = str(block.get("name") or "")
        selected = _vty_range(name)
        if selected is None:
            if name.lower().startswith("vty"):
                warnings.append({"code": "INVALID_VTY_RANGE", "block": name})
            continue
        for number in selected:
            row = effective.setdefault(number, {"number": number, "configured_by": [], "state": {}})
            if row["configured_by"]:
                warnings.append({"code": "OVERLAPPING_VTY_RANGE", "number": number,
                                 "later_block": name})
            row["configured_by"].append({"name": name, "block_index": block_index})
            if block.get("transport_input_removed") is True:
                # Une négation ultérieure doit effacer un transport VTY hérité.
                row["state"]["allowed_transports"] = None
            for field in fields:
                if block.get(field) is not None:
                    row["state"][field] = deepcopy(block[field])
    rows = []
    for number, item in sorted(effective.items()):
        state = item["state"]
        auth = state.get("authentication") or {}
        auth_method = auth.get("method")
        auth_list = auth.get("method_list")
        acl = _reference(state.get("access_list"), acl_names, partial=partial)
        method_ref = (_reference(auth_list, method_lists, partial=partial)
                      if auth_method == "aaa" else {"name": None, "status": "NOT_APPLICABLE"})
        local_account = ("PRESENT" if user_count else
                         "UNKNOWN" if partial else "MISSING") if auth_method == "local" else "NOT_APPLICABLE"
        aaa_mode = ("DISABLED" if aaa_enabled is False else "ENABLED" if aaa_enabled is True
                    else "UNKNOWN") if auth_method == "aaa" else "NOT_APPLICABLE"
        rows.append({"number": number, "configured_by": item["configured_by"],
                     "allowed_transports": state.get("allowed_transports"),
                     "transport_input_removed": state.get("transport_input_removed"),
                     "authentication_method": auth_method, "aaa_mode": aaa_mode,
                     "aaa_method_list": method_ref, "local_account": local_account,
                     "acl": acl, "idle_timeout_seconds": state.get("idle_timeout_seconds")})
    return rows, warnings


def analyze_management(document: dict, *, partial_config: bool = True) -> dict:
    """Return a source-independent dependency report, without CIS verdicts.

    `partial_config=True` treats unmatched references as UNKNOWN because an
    excerpt may not contain all object declarations.
    """
    if document.get("contract_version") != "1.0.0":
        raise ValueError("Expected the teammate router contract version 1.0.0")
    system = _object(document, "system")
    aaa = _object(system, "aaa")
    management = _object(system, "management")
    security = _object(document, "security")
    lines = _entries(system, "management", "lines")
    acl_names = {str(row["name"]) for row in security.get("acls") or [] if row.get("name")}
    methods = {str(row["name"]) for row in aaa.get("authentication_method_lists") or []
               if row.get("name") and row.get("service") == "login"
               and row.get("local_setting") != "removed"}
    users = len(aaa.get("local_users") or [])
    vty, warnings = _vty_view(lines, acl_names, methods, aaa.get("enabled"), users, partial_config)
    unresolved_vty = {}
    for row in vty:
        ref = row.get("acl") or {}
        if ref.get("status") in ("MISSING", "UNKNOWN"):
            unresolved_vty.setdefault((ref.get("name"), ref["status"]), []).append(row["number"])
    for (name, status), numbers in sorted(unresolved_vty.items()):
        warnings.append({"code": "VTY_ACL_UNRESOLVED", "scope": "vty", "reference":
                         {"name": name, "status": status}, "vty_lines": numbers})
    for row in _entries(document, "security", "acl_attachments"):
        if row.get("acl_name"):
            ref = _reference(row["acl_name"], acl_names, partial=partial_config)
            if ref["status"] != "RESOLVED":
                warnings.append({"code": "ACL_ATTACHMENT_UNRESOLVED", "reference": ref})
    group_deps = _method_dependencies(aaa, partial_config)
    server_deps = _server_group_dependencies(aaa, partial_config)
    if aaa.get("enabled") is False and any(row["authentication_method"] == "aaa" for row in vty):
        warnings.append({"code": "AAA_METHOD_REFERENCED_WHILE_DISABLED"})
    return {"schema_version": "6nlg.dependency.management.v1",
            "cis_verdicts_included": False, "partial_config": partial_config,
            "ssh_version": _object(management, "ssh").get("version"),
            "aaa_enabled": aaa.get("enabled"), "local_account_count": users,
            "aaa_groups": group_deps, "aaa_server_groups": server_deps,
            "effective_vty": vty, "diagnostics": warnings}
