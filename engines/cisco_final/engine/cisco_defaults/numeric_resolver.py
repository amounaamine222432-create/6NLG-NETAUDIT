"""Read-only numeric observations. No default activation or CIS verdicts."""
from dataclasses import dataclass, asdict
from .registry import Registry
from .context import AuditContext

SCALAR_IDS = frozenset({'2.1.1.1.4','2.1.1.1.5'})
LINE_KINDS = {'1.2.6':'aux','1.2.7':'con','1.2.8':'tty','1.2.9':'vty','1.2.10':'vty'}

@dataclass(frozen=True)
class NumericObservation:
    cis_id: str
    ir_path: str
    scope: str | None
    configured_value: int | None
    effective_value: int | None
    candidate_default: int
    status: str
    blockers: tuple[str,...]
    automatic_application: bool = False
    def to_dict(self): return asdict(self)

def observe_numeric(cis_id, ir, context, *, scope=None, observed=None, registry=None):
    """Scope is the exact IR line name or username; observed is caller-normalized evidence for that same scope, not raw CLI."""
    if not isinstance(context, AuditContext): raise TypeError('Expected AuditContext')
    if observed is not None and (type(observed) is not int or observed < 0): raise ValueError('Invalid operational integer')
    if scope is not None and (not isinstance(scope,str) or not scope.strip()): raise ValueError('Invalid scope')
    if hasattr(ir,'model_dump'): ir=ir.model_dump(mode='json')
    if not isinstance(ir,dict): raise TypeError('Expected IR object')
    row=(registry if registry is not None else Registry()).get(cis_id)
    default=row['candidate_default']
    if type(default) is not int: raise ValueError('Not a numeric candidate')
    path=row['ir_paths'][0]
    def result(status, configured=None, effective=None, blockers=()):
        return NumericObservation(cis_id,path,scope,configured,effective,default,status,tuple(blockers))
    if cis_id not in SCALAR_IDS and scope is None: return result('DEFERRED_SCOPE',blockers=('OBJECT_SCOPE_REQUIRED',))
    if cis_id in SCALAR_IDS and scope is not None: raise ValueError('Global parameter does not accept scope')
    val=ir
    for key in path.split('.'):
        if val is None: break
        if not isinstance(val,dict): return result('UNKNOWN',blockers=('INVALID_IR_STRUCTURE',))
        val=val.get(key)
    if cis_id not in SCALAR_IDS:
        if val is None: return result('UNKNOWN',blockers=('INVENTORY_UNOBSERVED',))
        if not isinstance(val,list) or any(not isinstance(x,dict) for x in val): return result('UNKNOWN',blockers=('INVALID_IR_STRUCTURE',))
        key='username' if cis_id=='1.2.1' else 'name'
        if cis_id in LINE_KINDS:
            import re
            kind=LINE_KINDS[cis_id]
            pattern=r'^(?:con|console)(?:\s|\d|$)' if kind=='con' else r'^'+kind+r'(?:\s|\d|$)'
            if not re.match(pattern,scope,re.I): return result('UNKNOWN',blockers=('WRONG_LINE_KIND',))
        matches=[x for x in val if x.get(key)==scope]
        if len(matches)!=1: return result('UNKNOWN',blockers=('SCOPE_NOT_UNIQUELY_OBSERVED',))
        val=matches[0].get('privilege_level' if cis_id=='1.2.1' else 'idle_timeout_seconds')
    if val is not None and (type(val) is not int or val<0 or (cis_id=='1.2.1' and val>15)):
        return result('UNKNOWN',blockers=('INVALID_NUMERIC_TYPE_OR_RANGE',))
    if cis_id=='1.2.1' and observed is not None and observed>15: raise ValueError('Invalid privilege')
    if val is not None and observed is not None and val!=observed: return result('CONFLICT',val,blockers=('CONFIG_OPERATIONAL_CONFLICT',))
    if observed is not None: return result('OPERATIONAL_OBSERVED',val,observed)
    if val is not None:
        blockers=('OPERATIONAL_EVIDENCE_REQUIRED',) if cis_id=='1.2.10' else ()
        return result('IR_VALUE_OBSERVED',val,val,blockers)
    blockers=['AUTOMATIC_APPLICATION_DISABLED']
    if context.configuration_scope=='PARTIAL': blockers.append('PARTIAL_CONFIG')
    if not context.completeness_verified: blockers.append('COMPLETENESS_UNVERIFIED')
    if context.os_family_attested!='ios' or not context.ios15_version_candidate: blockers.append('IOS15_SCOPE_UNVERIFIED')
    if not context.platform: blockers.append('PLATFORM_UNKNOWN')
    if context.conflicts: blockers.append('CONTEXT_CONFLICT')
    if cis_id=='1.2.10': blockers.append('OPERATIONAL_EVIDENCE_REQUIRED')
    if cis_id=='1.2.1': blockers.append('EXPLICIT_CONFIGURATION_CRITERION')
    return result('DEFAULT_BLOCKED',blockers=blockers)
