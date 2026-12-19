"""Read-only boolean candidates; no activation and no CIS verdicts."""
from dataclasses import dataclass, asdict
from .registry import Registry
from .context import AuditContext

# Only scalar global flags. Accounting collections and AUX lines need scope resolution.
SCALAR_IDS = frozenset({'1.1.1','1.4.1','1.4.2','2.1.2','2.1.3','2.1.4','2.1.5','2.1.6','2.1.7','2.1.8','2.2.1','2.3.1.1'})

@dataclass(frozen=True)
class BooleanObservation:
    cis_id: str
    ir_path: str | None
    configured_value: bool | None
    effective_value: bool | None
    candidate_default: bool
    status: str
    blockers: tuple[str, ...]
    automatic_application: bool = False
    def to_dict(self):
        return asdict(self)

def observe_boolean(cis_id, ir, context: AuditContext, *, registry=None, observed=None):
    """Observed is an optional, externally normalized operational boolean, not a raw CLI string."""
    if not isinstance(context, AuditContext):
        raise TypeError('Expected AuditContext')
    if observed is not None and type(observed) is not bool:
        raise ValueError('Operational value must be bool or None')
    if hasattr(ir, 'model_dump'):
        ir = ir.model_dump(mode='json')
    if not isinstance(ir, dict):
        raise TypeError('Expected IR object')
    row = (registry if registry is not None else Registry()).get(cis_id)
    default = row['candidate_default']
    if type(default) is not bool:
        raise ValueError('Not a boolean candidate')
    path = row['ir_paths'][0] if len(row['ir_paths']) == 1 else None
    def result(status, configured=None, effective=None, blockers=()):
        return BooleanObservation(cis_id,path,configured,effective,default,status,tuple(blockers))
    if cis_id not in SCALAR_IDS:
        return result('DEFERRED_SCOPE', blockers=('COLLECTION_OR_LINE_SCOPE_REQUIRED',))
    val = ir
    for key in path.split('.'):
        if val is None:
            break
        if not isinstance(val, dict):
            return result('UNKNOWN',blockers=('INVALID_IR_STRUCTURE',))
        val = val.get(key)
    if val is not None and type(val) is not bool:
        return result('UNKNOWN',blockers=('INVALID_BOOLEAN_TYPE',))
    if val is not None and observed is not None and val != observed:
        return result('CONFLICT',val,blockers=('CONFIG_OPERATIONAL_CONFLICT',))
    if observed is not None:
        return result('OPERATIONAL_OBSERVED',val,observed)
    if val is not None:
        return result('IR_VALUE_OBSERVED',val,val)
    blockers = ['AUTOMATIC_APPLICATION_DISABLED']
    if context.configuration_scope == 'PARTIAL': blockers.append('PARTIAL_CONFIG')
    if not context.completeness_verified: blockers.append('COMPLETENESS_UNVERIFIED')
    if context.os_family_attested != 'ios' or not context.ios15_version_candidate: blockers.append('IOS15_SCOPE_UNVERIFIED')
    if not context.platform: blockers.append('PLATFORM_UNKNOWN')
    if context.conflicts: blockers.append('CONTEXT_CONFLICT')
    return result('DEFAULT_BLOCKED',blockers=blockers)
