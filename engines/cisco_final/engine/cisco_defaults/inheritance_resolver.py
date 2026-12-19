"""Scoped, read-only inheritance observations; never emits CIS verdicts.
Missing local settings require independently attested coverage of that scope.
Removal markers are deliberately unresolved until dialect semantics are verified.
"""
from dataclasses import dataclass, asdict
from .context import AuditContext

@dataclass(frozen=True)
class InheritanceObservation:
    parameter: str
    effective_value: str | bool | None
    status: str
    source: str | None = None
    blockers: tuple[str, ...] = ()
    automatic_application: bool = False
    def to_dict(self): return asdict(self)

def observe_inheritance(ir, context, *, protocol, scope, parameter, local_scope_verified=False):
    """Scope must identify an observed object. Coverage flag is external attestation,
    not inferred from a complete running-config declaration. No secret values returned.
    """
    if not isinstance(context, AuditContext): raise TypeError('Expected AuditContext')
    if type(local_scope_verified) is not bool: raise TypeError('Expected bool')
    if hasattr(ir,'model_dump'): ir=ir.model_dump(mode='json')
    if not isinstance(ir,dict) or not isinstance(scope,dict): raise TypeError('Expected mappings')
    def out(status, value=None, source=None, reason=None):
        return InheritanceObservation(parameter,value,status,source,(reason,) if reason else ())
    def unknown(reason): return out('UNKNOWN',reason=reason)
    def rows(obj,key):
        v=obj.get(key)
        if v is None: return []
        if not isinstance(v,list) or any(not isinstance(x,dict) for x in v): raise ValueError('INVALID_IR_STRUCTURE')
        return v
    def one(items, **keys):
        hits=[x for x in items if all(x.get(k)==v for k,v in keys.items())]
        if len(hits)!=1: raise ValueError('SCOPE_NOT_UNIQUELY_OBSERVED')
        return hits[0]
    def auth(obj):
        a=obj.get('authentication')
        if a is None: return {}
        if not isinstance(a,dict): raise ValueError('INVALID_IR_STRUCTURE')
        return a
    def read(a, field, marker):
        if a.get(marker)=='removed': raise ValueError('REMOVAL_SEMANTICS_UNVERIFIED')
        v=a.get(field)
        if v is None and a.get(marker)=='configured': raise ValueError('CONFIGURED_VALUE_MISSING')
        if v is not None and (type(v) is not bool if field=='secret_configured' else type(v) is not str or not v.strip()): raise ValueError('INVALID_PARAMETER_VALUE')
        return v
    def inherit_guard():
        if not local_scope_verified: raise ValueError('LOCAL_SCOPE_COVERAGE_UNVERIFIED')
    if context.conflicts: return unknown('CONTEXT_CONFLICT')
    try:
        routing=ir.get('routing') or {}; system=ir.get('system') or {}
        if protocol=='aaa' and parameter=='method_list':
            line=one(rows(system.get('management') or {},'lines'),name=scope['line'])
            aaa=system.get('aaa') or {}; a=auth(line)
            if aaa.get('enabled') is not True: return unknown('AAA_ACTIVATION_UNVERIFIED')
            method=a.get('method'); name=a.get('method_list')
            if method is not None and method!='aaa': return out('LOCAL_OBSERVED',method,'line.authentication')
            if name is not None and method!='aaa': return unknown('AAA_METHOD_CONFLICT')
            inherited=name is None
            if inherited: inherit_guard(); name='default'
            ml=one(rows(aaa,'authentication_method_lists'),name=name,service='login')
            if ml.get('local_setting')=='removed' or not ml.get('methods'): return unknown('AAA_LIST_UNRESOLVED')
            return out('INHERITED_OBSERVED' if inherited else 'LOCAL_OBSERVED',name,'aaa.login.default' if inherited else 'line.authentication')
        if protocol=='eigrp' and parameter in ('method','key_chain_reference'):
            p=one(rows(routing,'eigrp'),mode='named',name=scope['process'])
            af=one(rows(p,'address_families'),afi=scope['afi'],safi=scope.get('safi'),network_instance=scope.get('network_instance'),autonomous_system=scope['autonomous_system'])
            settings=rows(af,'interface_settings'); interface=scope['interface']
            if interface=='default': return unknown('CONCRETE_INTERFACE_REQUIRED')
            local=one(settings,interface=interface)
            marker='mode_setting' if parameter=='method' else 'key_chain_setting'
            v=read(auth(local),parameter,marker)
            if v is not None: return out('LOCAL_OBSERVED',v,'eigrp.af-interface')
            inherit_guard(); parent=one(settings,interface='default'); v=read(auth(parent),parameter,marker)
            return out('INHERITED_OBSERVED',v,'eigrp.af-interface.default') if v is not None else unknown('PARENT_VALUE_UNOBSERVED')
        if protocol=='ospf' and parameter=='method':
            p=one(rows(routing,'ospf'),identifier=scope['process'],network_instance=scope.get('network_instance'),version=2)
            area=one(rows(p,'areas'),area_id=scope['area']); interface=scope['interface']
            if interface not in (area.get('interfaces') or []): return unknown('AREA_MEMBERSHIP_UNVERIFIED')
            local=one(rows(p,'interface_settings'),interface=interface)
            # Interface auth may also reside in the global interface-authentication list.
            extra=[x for x in rows(routing,'interface_authentication') if x.get('protocol')=='ospf' and x.get('interface')==interface]
            if extra: return unknown('MULTIPLE_AUTHENTICATION_REPRESENTATIONS')
            v=read(auth(local),'method','mode_setting')
            if v is not None: return out('LOCAL_OBSERVED',v,'ospf.interface')
            inherit_guard(); v=read(auth(area),'method','mode_setting')
            return out('INHERITED_OBSERVED',v,'ospf.area') if v is not None else unknown('PARENT_VALUE_UNOBSERVED')
        if protocol=='bgp' and parameter=='secret_configured':
            p=one(rows(routing,'bgp'),local_as=scope['local_as'],network_instance=scope.get('network_instance'))
            peer=one(rows(p,'neighbors'),peer=scope['peer'])
            if p.get('address_families'): return unknown('BGP_ADDRESS_FAMILY_SCOPE_DEFERRED')
            v=read(auth(peer),parameter,'local_setting')
            if v is not None: return out('LOCAL_OBSERVED',v,'bgp.neighbor')
            inherit_guard(); seen=set(); group=peer.get('inherited_group')
            while group:
                if group in seen: return unknown('INHERITANCE_CYCLE')
                seen.add(group); parent=one(rows(p,'peer_groups'),name=group)
                v=read(auth(parent),parameter,'local_setting')
                if v is not None: return out('INHERITED_OBSERVED',v,'bgp.peer-group:'+group)
                group=parent.get('inherited_group')
            return unknown('PARENT_VALUE_UNOBSERVED')
        return out('DEFERRED_SCOPE',reason='UNSUPPORTED_PARAMETER')
    except (ValueError,KeyError,TypeError,AttributeError) as exc:
        return unknown(str(exc) if isinstance(exc,ValueError) else 'INVALID_OR_INCOMPLETE_SCOPE')
