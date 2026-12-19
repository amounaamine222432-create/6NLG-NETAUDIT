"""Observation-only applicability proposals. No CIS verdict or default activation."""
from dataclasses import dataclass
from .registry import Registry
from .context import AuditContext

@dataclass(frozen=True)
class Applicability:
    cis_id: str
    status: str
    reason: str
    evidence: str
    automatic_application: bool = False

LINE = {'1.1.5':'tty','1.2.8':'tty','1.2.3':'aux','1.2.6':'aux','1.2.11':'aux'}
SNMP = {'1.5.5','1.5.6','1.5.7','1.5.8','1.5.9','1.5.10'}
ROUTING = {**{f'3.3.1.{i}': 'eigrp' if i<=3 else 'eigrp_named' if i<=7 else 'eigrp_classic' for i in range(1,10)}, **{f'3.3.2.{i}':'ospf' for i in range(1,3)}, **{f'3.3.3.{i}':'ripv2' for i in range(1,6)}, '3.3.4.1':'bgp'}
CONDITIONAL = set(LINE)|SNMP|set(ROUTING)|{'1.5.1','2.4.2','2.4.4','3.1.4'}
SCOPES = set(LINE.values())|set(ROUTING.values())|{'snmp_disabled','snmp_required','snmp_groups','snmp_users','aaa_remote','tftp','urpf'}

def resolve_all(ir, context, *, verified_scope=None, approved_exceptions=(), registry=None):
    """verified_scope is independently reviewed, per-scope presence evidence (bool).
    approved_exceptions is a separately reviewed CIS rule allowlist, not inferred.
    Neither input is authenticated by this module. No global completeness inference.
    """
    if not isinstance(context, AuditContext): raise TypeError('AuditContext required')
    if hasattr(ir,'model_dump'): ir=ir.model_dump(mode='json')
    if not isinstance(ir,dict): raise TypeError('IR object required')
    # Context must be derived from the same snapshot by the caller.
    if context.automatic_application: raise ValueError('Observation only')
    verified = {} if verified_scope is None else verified_scope
    if not isinstance(verified,dict) or any(k not in SCOPES or type(v) is not bool for k,v in verified.items()): raise ValueError('Invalid scope attestation')
    approved=set(approved_exceptions)
    if not approved <= CONDITIONAL: raise ValueError('Unsupported exception')
    reg=registry or Registry(); system=ir.get('system') or {}; routing=ir.get('routing') or {}; snmp=system.get('snmp') or {}; aaa=system.get('aaa') or {}
    observed={k:True for k in ('eigrp','ospf','bgp') if routing.get(k)}
    for p in routing.get('eigrp') or []:
        if p.get('mode') in ('named','classic'): observed['eigrp_'+p['mode']]=True
    if routing.get('eigrp_interfaces'): observed.update(eigrp=True,eigrp_classic=True)
    for p in routing.get('rip') or []:
        for scope in [p]+(p.get('address_families') or []):
            if scope.get('version')==2: observed['ripv2']=True
            for i in scope.get('interface_settings') or []:
                if 2 in (i.get('send_versions') or []) or 2 in (i.get('receive_versions') or []): observed['ripv2']=True
    for a in routing.get('interface_authentication') or []:
        if a.get('protocol')=='ospf': observed['ospf']=True
    if aaa.get('servers') or aaa.get('server_groups') or aaa.get('radius_source_interface') or aaa.get('tacacs_source_interface'): observed['aaa_remote']=True
    for k in ('aux','tty'):
        if getattr(context,k+'_present') is True: observed[k]=True
    if context.tftp_in_use is True: observed['tftp']=True
    if context.urpf_interfaces: observed['urpf']=True
    if snmp.get('enabled') is False: observed['snmp_disabled']=True
    if snmp.get('enabled') is True: observed['snmp_disabled']=False
    elif snmp.get('enabled') is not False and any(snmp.get(k) for k in ('communities','hosts','groups','users')): observed['snmp_disabled']=False
    if snmp.get('groups'): observed['snmp_groups']=True
    if snmp.get('users'): observed['snmp_users']=True
    if context.snmp_in_use is not None: observed['snmp_required']=context.snmp_in_use
    if context.tftp_in_use is False: observed['tftp']=False
    for k in ('aux','tty'):
        if getattr(context,k+'_present') is False: observed[k]=False
    def result(cid,status,reason,evidence): return Applicability(cid,status,reason,evidence)
    def decide(cid,key,invert=False):
        a=observed.get(key); b=verified.get(key)
        if key=='snmp_disabled' and snmp.get('enabled') is False and any(snmp.get(k) for k in ('communities','hosts','groups','users')): return result(cid,'CONFLICT','SNMP disabled with configured objects; requires review',key)
        if a is not None and b is not None and a!=b: return result(cid,'CONFLICT','IR/context contradicts attestation',key)
        if any(x.startswith(key+'_') for x in context.conflicts) or (key=='urpf' and context.conflicts and 'urpf_scope_not_fully_observed' in context.conflicts): return result(cid,'CONFLICT','Context conflict',key)
        effective=b if b is not None else a
        if effective is None: return result(cid,'UNDETERMINED','Scope not established',key)
        if effective != invert: return result(cid,'APPLICABLE','Relevant scope observed',key)
        if b is not None and cid in approved: return result(cid,'NOT_APPLICABLE','Verified scope and reviewed exception',key)
        return result(cid,'UNDETERMINED','Absence or exception not independently approved',key)
    out={}
    for cid in reg.ids():
        if cid in LINE: r=decide(cid,LINE[cid])
        elif cid in ROUTING: r=decide(cid,ROUTING[cid])
        elif cid=='1.5.1':
            r=result(cid,'APPLICABLE','Explicit SNMP disablement can be evaluated','snmp_disabled') if snmp.get('enabled') is False else decide(cid,'snmp_required',True)
        elif cid in SNMP:
            if observed.get('snmp_disabled') is True or verified.get('snmp_disabled') is True: r=decide(cid,'snmp_disabled',True)
            elif cid in ('1.5.9','1.5.10'): r=decide(cid,'snmp_groups' if cid=='1.5.9' else 'snmp_users')
            else: r=result(cid,'APPLICABLE','Evaluate required SNMP configuration','system.snmp')
        elif cid in ('2.4.2','2.4.4','3.1.4'): r=decide(cid,{'2.4.2':'aaa_remote','2.4.4':'tftp','3.1.4':'urpf'}[cid])
        else: r=result(cid,'APPLICABLE','Baseline requirement; no exception implemented','registry')
        out[cid]=r
    return out
