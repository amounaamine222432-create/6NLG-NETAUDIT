"""Read-only textual observations. Documentary prose is never an effective value."""
from dataclasses import dataclass, asdict
from .registry import Registry
from .context import AuditContext

SEVERITIES = frozenset(('emergencies','alerts','critical','errors','warnings','notifications','informational','debugging'))
SUPPORTED = {'2.1.1.1.1':'Router','2.2.3':'debugging','2.2.5':'informational','1.5.4':'ro','3.3.3.5':'text'}

@dataclass(frozen=True)
class TextualObservation:
    cis_id: str
    ir_path: str
    scope: str | int | None
    configured_value: str | None
    effective_value: str | None
    candidate_default: str | None
    documentary_text: str
    status: str
    blockers: tuple[str,...]
    automatic_application: bool = False
    def to_dict(self): return asdict(self)

def observe_textual(cis_id, ir, context, *, scope=None, observed=None, registry=None):
    """SNMP scope is a redacted collection index, RIP scope an interface name.
    Operational input is caller-normalized and must concern the identical scope.
    RIP process settings and VRF ambiguity are deliberately deferred.
    """
    if not isinstance(context, AuditContext): raise TypeError('Expected AuditContext')
    if hasattr(ir,'model_dump'): ir=ir.model_dump(mode='json')
    if not isinstance(ir,dict): raise TypeError('Expected IR object')
    row=(registry if registry is not None else Registry()).get(cis_id)
    text=row['candidate_default']
    if type(text) is not str: raise ValueError('Not a textual registry entry')
    path=row['ir_paths'][0]; candidate=SUPPORTED.get(cis_id)
    def result(status, configured=None, effective=None, blockers=()):
        return TextualObservation(cis_id,path,scope,configured,effective,candidate,text,status,tuple(blockers))
    if cis_id not in SUPPORTED: return result('DEFERRED_SCOPE',blockers=('DOCUMENTARY_OR_NON_TEXTUAL_IR_SEMANTICS',))
    if cis_id not in ('1.5.4','3.3.3.5') and scope is not None: raise ValueError('Global parameter does not accept scope')
    if cis_id in ('1.5.4','3.3.3.5') and scope is None: return result('DEFERRED_SCOPE',blockers=('OBJECT_SCOPE_REQUIRED',))
    val=ir
    for key in path.split('.'):
        if val is None: break
        if not isinstance(val,dict): return result('UNKNOWN',blockers=('INVALID_IR_STRUCTURE',))
        val=val.get(key)
    if cis_id in ('1.5.4','3.3.3.5'):
        if not isinstance(val,list) or any(not isinstance(x,dict) for x in val): return result('UNKNOWN',blockers=('INVENTORY_UNOBSERVED_OR_INVALID',))
        if cis_id=='1.5.4':
            if type(scope) is not int or not 0<=scope<len(val): return result('UNKNOWN',blockers=('INVALID_COMMUNITY_INDEX',))
            val=val[scope].get('access')
        else:
            if not isinstance(scope,str) or not scope.strip(): raise ValueError('Expected interface name')
            matches=[x for x in val if x.get('protocol')=='rip' and x.get('interface')==scope]
            if len(matches)!=1 or matches[0].get('network_instance') is not None: return result('DEFERRED_SCOPE',blockers=('RIP_CONTEXT_UNRESOLVED',))
            auth=matches[0].get('authentication')
            if auth is not None and not isinstance(auth,dict): return result('UNKNOWN',blockers=('INVALID_IR_STRUCTURE',))
            auth=auth or {}
            if auth.get('mode_setting')=='removed': return result('DEFERRED_SCOPE',blockers=('RIP_MODE_REMOVAL_REQUIRES_RESOLUTION',))
            method=auth.get('method'); algorithm=auth.get('algorithm') or auth.get('native_method')
            if method=='message_digest' and isinstance(algorithm,str) and algorithm.lower()=='md5': val='md5'
            elif method=='plaintext': val='text'
            elif method is None and algorithm is None: val=None
            else: return result('UNKNOWN',blockers=('RIP_MODE_UNRESOLVED',))
    def normalize(v):
        if v is None: return None
        if type(v) is not str or not v.strip(): raise ValueError('Invalid text')
        if cis_id=='2.1.1.1.1': return v
        v=v.lower()
        allowed=SEVERITIES if cis_id in ('2.2.3','2.2.5') else {'ro','rw'} if cis_id=='1.5.4' else {'text','md5'}
        if v not in allowed: raise ValueError('Unsupported value')
        return v
    observed=normalize(observed)
    if cis_id=='1.5.4' and val=='unknown': return result('UNKNOWN',blockers=('EXPLICIT_UNKNOWN_ACCESS',))
    try: val=normalize(val)
    except ValueError: return result('UNKNOWN',blockers=('INVALID_TEXTUAL_VALUE',))
    if val is not None and observed is not None and val!=observed: return result('CONFLICT',val,blockers=('CONFIG_OPERATIONAL_CONFLICT',))
    if observed is not None: return result('OPERATIONAL_OBSERVED',val,observed)
    if val is not None: return result('IR_VALUE_OBSERVED',val,val)
    blockers=['AUTOMATIC_APPLICATION_DISABLED']
    if context.configuration_scope=='PARTIAL': blockers.append('PARTIAL_CONFIG')
    if not context.completeness_verified: blockers.append('COMPLETENESS_UNVERIFIED')
    if context.os_family_attested!='ios' or not context.ios15_version_candidate: blockers.append('IOS15_SCOPE_UNVERIFIED')
    if not context.platform: blockers.append('PLATFORM_UNKNOWN')
    if context.conflicts: blockers.append('CONTEXT_CONFLICT')
    if cis_id=='3.3.3.5': blockers.append('RIP_VERSION_AND_KEY_CHAIN_REQUIRED')
    return result('DEFAULT_BLOCKED',blockers=blockers)
