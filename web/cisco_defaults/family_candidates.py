"""5.4.2–11: conservative candidate evaluations; no production changes.
Inventory attestations are external, per-control, not inferred from complete mode.
Historical predicates are reused where no specialized predicate is implemented.
"""
from collections import Counter
from copy import deepcopy
from audit_engine.cis90_all import evaluate_cis90
from .integration_contract import prepare_snapshot, validate_outputs, VERDICTS
from .effective_resolver import EffectiveValuesResolver
from .context import build_context
from .dependency_resolver import observe_dependency
from .inheritance_resolver import observe_inheritance
from .aaa_candidate import evaluate_aaa_candidates

FAMILIES = {
    'administration':tuple(f'1.2.{i}' for i in range(1,12)),
    'banners':tuple(f'1.3.{i}' for i in range(1,4)),
    'passwords':tuple(f'1.4.{i}' for i in range(1,4)),
    'snmp':tuple(f'1.5.{i}' for i in range(1,11)),
    'ssh_ip':tuple([f'2.1.1.1.{i}' for i in range(1,6)]+['2.1.1.2']+[f'2.1.{i}' for i in range(2,9)]),
    'logging':tuple(f'2.2.{i}' for i in range(1,8)),
    'ntp':tuple([f'2.3.1.{i}' for i in range(1,5)]+['2.3.2']),
    'source_interfaces':tuple(f'2.4.{i}' for i in range(1,5)),
    'network_security':('3.1.1','3.1.3','3.1.4'),
    'routing':tuple([f'3.3.1.{i}' for i in range(1,10)]+[f'3.3.2.{i}' for i in range(1,3)]+[f'3.3.3.{i}' for i in range(1,6)]+['3.3.4.1']),
}
IDS = frozenset(c for ids in FAMILIES.values() for c in ids)
BOOL = {'1.4.1':True,'1.4.2':True,'2.1.2':False,'2.1.3':False,'2.1.4':False,'2.1.5':False,'2.1.6':True,'2.1.7':True,'2.1.8':False,'2.2.1':True,'2.3.1.1':True}
NUM = {'2.1.1.1.4':60,'2.1.1.1.5':3}
UNIVERSAL = set(FAMILIES['administration'])-{'1.2.4'} | {'1.4.3','1.5.2','1.5.3','1.5.4','1.5.5','1.5.9','1.5.10','2.3.1.4','2.4.2','3.1.3','3.1.4'} | set(FAMILIES['routing'])
FACTS = {'2.1.1.1.3':'rsa_modulus_bits','2.1.1.1.4':'ssh_timeout_seconds','2.1.1.1.5':'ssh_authentication_retries','2.1.1.2':'ssh_version','2.2.1':'logging_enabled'}

def evaluate_family_candidates(ir, *, family=None, partial_config=True, operational_evidence=None,
        verified_scope=None, approved_exceptions=(), verified_inventory=(), outputs=None, collected_at=None, now=None):
    if type(partial_config) is not bool: raise ValueError('partial_config must be bool')
    if family is not None and family not in FAMILIES: raise ValueError('Unknown family')
    covered=set(verified_inventory)
    if not covered <= IDS: raise ValueError('Unknown inventory control')
    doc=prepare_snapshot(ir)
    baseline=evaluate_cis90(deepcopy(doc),partial_config=partial_config,operational_evidence=deepcopy(operational_evidence))
    # Partial-mode static reference prevents complete-mode absence/default inference.
    static=evaluate_cis90(deepcopy(doc),partial_config=True)
    old={r['cis_id']:r['status'] for r in baseline['automated']}
    ref={r['cis_id']:r['status'] for r in static['automated']}
    s=doc['system']; routing=doc['routing']; lines=s['management'].get('lines') or []; users=s['aaa'].get('local_users') or []; communities=s['snmp'].get('communities') or []
    scopes={}
    if users: scopes['1.2.1']=[u['username'] for u in users]
    for cid,kind in {'1.2.6':'aux','1.2.7':'con','1.2.8':'tty','1.2.9':'vty','1.2.10':'vty'}.items():
        names=[x['name'] for x in lines if x['name'].lower().startswith(kind)]
        if names: scopes[cid]=names
    if communities: scopes['1.5.4']=list(range(len(communities)))
    report=EffectiveValuesResolver().resolve(doc,partial_config=partial_config,operational_evidence=operational_evidence,verified_scope=verified_scope,approved_exceptions=approved_exceptions,scopes=scopes,outputs=outputs,collected_at=collected_at,now=now)
    validate_outputs(baseline,report)
    ctx=build_context(doc,partial_config=partial_config,operational_evidence=operational_evidence)
    facts=(report['evidence'] or {}).get('facts',{})
    def dep(cid, kind, scope):
        return observe_dependency(doc,ctx,dependency=kind,scope=scope,inventory_verified=cid in covered).status
    def aggregate(values,cid):
        if 'FAIL' in values: return 'FAIL'
        if not values or 'UNKNOWN' in values or cid not in covered: return 'UNKNOWN'
        return 'PASS'
    def depval(status): return {'SATISFIED':'PASS','BROKEN':'FAIL','UNKNOWN':'UNKNOWN'}[status]
    def observed(cid,predicate):
        obs=report['controls'][cid]['observations']; values=[]
        for o in obs:
            values.append(('PASS' if predicate(o['effective_value']) else 'FAIL') if o['status'] in ('IR_VALUE_OBSERVED','OPERATIONAL_OBSERVED') else 'UNKNOWN')
        return values
    def decide(cid):
        row=report['controls'][cid]; app=row['applicability']['status']; obs=row['observations']; f=facts.get(FACTS.get(cid),{})
        if app=='CONFLICT' or any(o['status']=='CONFLICT' for o in obs) or f.get('status') in ('CONFLICT','CONFLICT_OR_INVALID'): return 'UNKNOWN','CONFLICT'
        if app=='NOT_APPLICABLE': return 'NOT_APPLICABLE','REVIEWED_SCOPE_EXCEPTION'
        if app!='APPLICABLE': return 'UNKNOWN','APPLICABILITY_UNVERIFIED'
        if cid in BOOL: return observed(cid,lambda v:v is BOOL[cid])[0],'BOOLEAN_EFFECTIVE_OBSERVATION'
        if cid in NUM: return observed(cid,lambda v:0<v<=NUM[cid])[0],'NUMERIC_EFFECTIVE_OBSERVATION'
        if cid in ('1.2.1','1.2.6','1.2.7','1.2.8','1.2.9'):
            return aggregate(observed(cid,lambda v:v==1 if cid=='1.2.1' else 0<v<=600),cid),'SCOPED_NUMERIC_OBSERVATIONS'
        if cid=='1.2.10':
            vals=observed(cid,lambda v:0<v<=600)
            return ('FAIL' if 'FAIL' in vals else 'UNKNOWN'),'VTY_OPERATIONAL_COVERAGE_REQUIRED'
        if cid in ('2.1.1.1.3','2.1.1.2'):
            ssh=s['management']['ssh']; configured=ssh.get('rsa_modulus_bits' if cid.endswith('.3') else 'version')
            if cid=='2.1.1.2' and ssh.get('version_setting')=='removed': configured=None
            if f.get('status')=='OBSERVED':
                v=f['value']
                if configured is not None and str(configured)!=str(v): return 'UNKNOWN','CONFIG_OPERATIONAL_CONFLICT'
                return ('PASS' if (v>=2048 if cid.endswith('.3') else v=='2') else 'FAIL'),'VALIDATED_OPERATIONAL_OBSERVATION'
            if configured is None: return 'UNKNOWN','VALUE_UNOBSERVED'
            return ('PASS' if (configured>=2048 if cid.endswith('.3') else configured==2) else 'FAIL'),'EXPLICIT_SSH_VALUE'
        if cid in ('2.2.3','2.2.5'):
            ranks=('emergencies','alerts','critical','errors','warnings','notifications','informational','debugging')
            return observed(cid,lambda v:v in ranks and (ranks.index(v)<=2 if cid=='2.2.3' else ranks.index(v)>=6))[0],'TEXTUAL_SEVERITY_OBSERVATION'
        if cid=='1.5.4':
            if not communities: return ('PASS' if cid in covered else 'UNKNOWN'),'COMMUNITY_INVENTORY'
            return aggregate(observed(cid,lambda v:v=='ro'),cid),'SCOPED_COMMUNITY_ACCESS'
        if cid in ('1.5.5','1.5.6'):
            vals=[depval(dep(cid,'snmp_acl',{'acl':c['access_list']})) if c.get('access_list') else 'UNKNOWN' for c in communities]
            if cid=='1.5.6' and 'PASS' in vals: return 'PASS','ACL_REFERENCE_RESOLVED_ONLY'
            return aggregate(vals,cid),'SNMP_ACL_DEPENDENCIES'
        if cid=='1.5.10':
            vals=[]
            for u in s['snmp'].get('users') or []:
                a=u.get('privacy_algorithm'); g=u.get('group_reference')
                if a and ('des' in a.lower() or 'aes-64' in a.lower()): vals.append('FAIL')
                elif a and 'aes' in a.lower() and g: vals.append(depval(dep(cid,'snmp_group',{'group':g})))
                else: vals.append('UNKNOWN')
            return aggregate(vals,cid),'SNMP_USER_GROUP_DEPENDENCIES'
        if cid=='2.3.1.3':
            vals=[depval(dep(cid,'ntp_trusted_key',{'key_id':k})) for k in s['ntp'].get('trusted_key_ids') or []]
            return ('PASS' if 'PASS' in vals else 'FAIL' if vals and all(v=='FAIL' for v in vals) and cid in covered else 'UNKNOWN'),'NTP_TRUSTED_KEY_DEPENDENCIES'
        if cid=='2.3.1.4':
            vals=[depval(dep(cid,'ntp_key',{'key_id':x['authentication_key_id']})) if x.get('authentication_key_id') is not None else 'UNKNOWN' for x in s['ntp'].get('servers') or []]
            return aggregate(vals,cid),'NTP_SERVER_KEY_DEPENDENCIES'
        if cid in ('2.2.7','2.4.2','2.4.3','2.4.4'):
            sources={'2.2.7':[s['logging'].get('source_interface')],'2.4.2':[s['aaa'].get('radius_source_interface'),s['aaa'].get('tacacs_source_interface')],'2.4.3':[s['ntp'].get('source_interface')],'2.4.4':[(s.get('file_transfer',{}).get('tftp') or {}).get('source_interface')]}[cid]
            vals=[depval(dep(cid,'source_interface',{'interface':x,'require_loopback':cid in ('2.4.3','2.4.4')})) for x in sources if x]
            if cid=='2.4.2': return aggregate(vals,cid),'SOURCE_INTERFACE_DEPENDENCIES'
            return (vals[0] if vals else 'UNKNOWN'),'SOURCE_INTERFACE_DEPENDENCY'
        if cid=='3.3.4.1':
            vals=[]
            for p in routing.get('bgp') or []:
                for n in p.get('neighbors') or []:
                    o=observe_inheritance(doc,ctx,protocol='bgp',scope={'local_as':p['local_as'],'network_instance':p.get('network_instance'),'peer':n['peer']},parameter='secret_configured',local_scope_verified=cid in covered)
                    vals.append(('PASS' if o.effective_value is True else 'FAIL') if o.status in ('LOCAL_OBSERVED','INHERITED_OBSERVED') else 'UNKNOWN')
            return aggregate(vals,cid),'BGP_SCOPED_INHERITANCE'
        if cid=='3.1.4':
            if not ctx.urpf_interfaces: return 'UNKNOWN','URPF_SCOPE_REQUIRED'
            by_name={i['name']:i for i in doc.get('interfaces') or []}
            vals=['PASS' if by_name.get(n,{}).get('urpf_enabled') is True else 'FAIL' if by_name.get(n,{}).get('urpf_enabled') is False else 'UNKNOWN' for n in ctx.urpf_interfaces]
            return aggregate(vals,cid),'URPF_SCOPED_INTERFACES'
        if cid in ('3.3.1.6','3.3.1.7','3.3.1.8','3.3.1.9','3.3.3.4'):
            vals=[]
            if cid in ('3.3.1.6','3.3.1.7'):
                for p in routing.get('eigrp') or []:
                    if p.get('mode')!='named': continue
                    for af in p.get('address_families') or []:
                        for i in af.get('interface_settings') or []:
                            field='key_chain_reference' if cid.endswith('.6') else 'method'
                            if i.get('interface')=='default': v=(i.get('authentication') or {}).get(field)
                            else:
                                o=observe_inheritance(doc,ctx,protocol='eigrp',scope={'process':p.get('name'),'afi':af.get('afi'),'safi':af.get('safi'),'network_instance':af.get('network_instance'),'autonomous_system':af.get('autonomous_system'),'interface':i['interface']},parameter=field,local_scope_verified=cid in covered)
                                v=o.effective_value
                            vals.append('UNKNOWN' if v is None else depval(dep(cid,'routing_key_chain',{'chain':v})) if field=='key_chain_reference' else 'PASS' if v=='md5' else 'FAIL')
            else:
                items=list(routing.get('eigrp_interfaces') or []) if cid.startswith('3.3.1') else [x for x in routing.get('interface_authentication') or [] if x.get('protocol')=='rip']
                if cid=='3.3.3.4':
                    for p in routing.get('rip') or []:
                        for af in [p]+(p.get('address_families') or []): items.extend(af.get('interface_settings') or [])
                for i in items:
                    a=i.get('authentication') or {}; field='method' if cid=='3.3.1.9' else 'key_chain_reference'; v=a.get(field)
                    vals.append('UNKNOWN' if v is None else depval(dep(cid,'routing_key_chain',{'chain':v})) if field=='key_chain_reference' else 'PASS' if v=='md5' else 'FAIL')
            return aggregate(vals,cid),'ROUTING_SCOPED_AUTHENTICATION'
        if cid=='3.1.3' and cid in covered and not any(i.get('kind')=='tunnel' for i in doc.get('interfaces') or []): return 'PASS','VERIFIED_TUNNEL_INVENTORY'
        # Remaining predicates: historical partial-mode checks, conservative coverage gate.
        v=ref[cid]
        if v=='NOT_APPLICABLE': v='UNKNOWN'
        if v=='PASS' and cid in UNIVERSAL and cid not in covered: return 'UNKNOWN','INVENTORY_COVERAGE_UNVERIFIED'
        # Explicit absence checks supported by independently reviewed collection only.
        if cid in ('1.5.2','1.5.3') and cid in covered and v=='UNKNOWN':
            weak='private' if cid=='1.5.2' else 'public'
            if all(c.get('weak_default_kind')!=weak and (c.get('weak_default_kind') is not None or c.get('default_name_classification_verified') is True) for c in communities): return 'PASS','VERIFIED_COMMUNITY_INVENTORY'
        return v,'LEGACY_PARTIAL_PREDICATE_REUSED'
    selected=IDS if family is None else set(FAMILIES[family]); rows=[]
    for name,ids in FAMILIES.items():
        for cid in ids:
            if cid not in selected: continue
            v,reason=decide(cid)
            if v not in VERDICTS: raise ValueError('Invalid candidate verdict')
            rows.append({'cis_id':cid,'family':name,'baseline_verdict':old[cid],'retained_verdict':old[cid],'candidate_verdict':v,'reason_code':reason,'applicability':report['controls'][cid]['applicability']['status']})
    return _result(rows)

def _result(rows):
    return {'mode':'FAMILY_CANDIDATE_ONLY','automatic_application':False,'verdict_changes_authorized':False,'controls':rows,'summary':{'candidate_verdicts':dict(Counter(r['candidate_verdict'] for r in rows)),'candidate_changes':sum(r['candidate_verdict']!=r['baseline_verdict'] for r in rows)}}

def evaluate_all_candidates(ir, **kwargs):
    """Combine phase 5.4.1 and remaining families; AAA uses its original API."""
    remaining=evaluate_family_candidates(ir,**kwargs)
    if kwargs.get('family') is not None: raise ValueError('All controls required')
    aaa=evaluate_aaa_candidates(ir,**{k:v for k,v in kwargs.items() if k in ('partial_config','operational_evidence','verified_scope','approved_exceptions')})
    rows=[dict(r,family='aaa') for r in aaa['controls']]+remaining['controls']
    if len(rows)!=87 or len({r['cis_id'] for r in rows})!=87: raise ValueError('Coverage mismatch')
    return _result(rows)
