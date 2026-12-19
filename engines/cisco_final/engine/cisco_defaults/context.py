"""Observation-only context; never authorizes defaults or emits CIS verdicts."""
from dataclasses import dataclass, asdict
import re

@dataclass(frozen=True)
class AuditContext:
    vendor: str | None
    platform: str | None
    software_version: str | None
    ios15_version_candidate: bool
    os_family_attested: str | None
    configuration_scope: str
    completeness_verified: bool
    observed_lines: tuple[str, ...]
    observed_interfaces: tuple[str, ...]
    observed_protocols: tuple[str, ...]
    aux_present: bool | None
    tty_present: bool | None
    snmp_in_use: bool | None
    tftp_in_use: bool | None
    urpf_interfaces: tuple[str, ...] | None
    conflicts: tuple[str, ...]
    automatic_application: bool = False

    def to_dict(self):
        return asdict(self)


def build_context(ir, *, partial_config=True, os_family_attested=None, operational_evidence=None):
    """Caller scope is a declaration, not proof. Attestation is external input."""
    if type(partial_config) is not bool:
        raise ValueError('partial_config must be boolean')
    if os_family_attested not in (None, 'ios', 'iosxe', 'iosxr', 'other'):
        raise ValueError('Unsupported OS family attestation')
    if hasattr(ir, 'model_dump'):
        ir = ir.model_dump(mode='json')
    if not isinstance(ir, dict):
        raise ValueError('IR must be an object')
    from audit_engine.operational_evidence import normalize_evidence
    ev = normalize_evidence(operational_evidence)
    device = ir.get('device') or {}
    system = ir.get('system') or {}
    routing = ir.get('routing') or {}
    lines = tuple(x['name'] for x in (system.get('management') or {}).get('lines') or [] if x.get('name'))
    interfaces = tuple(x['name'] for x in ir.get('interfaces') or [] if x.get('name'))
    protocols = tuple(p for p in ('eigrp','ospf','rip','bgp') if routing.get(p))
    version = device.get('software_version')
    vendor = device.get('vendor')
    inv = ev.get('line_inventory') or {}
    conflicts = []
    presence = {}
    for kind in ('aux','tty'):
        observed = any(re.match(r'^'+kind+r'(?:\s|\d|$)', n, re.I) for n in lines)
        declared = inv.get(kind+'_present')
        if observed and declared is False:
            conflicts.append(kind+'_inventory_conflict')
            presence[kind] = None
        else:
            presence[kind] = True if observed else declared
    urpf = ev.get('urpf_interfaces')
    if urpf and not set(urpf).issubset(interfaces):
        conflicts.append('urpf_scope_not_fully_observed')
    return AuditContext(vendor, device.get('platform'), version,
        bool(isinstance(version,str) and re.fullmatch(r'15\.\d+(?:\(\d+[a-zA-Z]?\))?(?:[A-Za-z]+\d*)?',version)),
        os_family_attested, 'PARTIAL' if partial_config else 'COMPLETE_DECLARED', False,
        lines, interfaces, protocols, presence['aux'], presence['tty'], ev.get('snmp_in_use'),
        ev.get('tftp_in_use'), tuple(urpf) if urpf is not None else None, tuple(conflicts))
