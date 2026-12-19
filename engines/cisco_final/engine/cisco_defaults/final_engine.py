"""Consolidated CLI audit. Historical decisions remain comparative, not truth.
Attestations are explicitly operator-reviewed claims, never authenticated by code.
"""
import argparse, csv, json, re
from collections import Counter
from datetime import datetime
from pathlib import Path
from .cli_review_v3 import review_v3, attest, digest
from .integration_contract import prepare_snapshot, VERDICTS, MANUAL
from .effective_resolver import EffectiveValuesResolver
from .registry import Registry
from .family_candidates import FACTS

# Explicit evidence predicates selected after inspection of existing evaluator.
# Never accept a complete-mode verdict merely because the previous engine did.
DEFAULTS={
 '2.1.1.1.4':('management.ssh.timeout_seconds',120,60,'https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/security/d1/sec-d1-cr-book/sec-cr-i3.html'),
 '2.2.3':('logging.console_severity','debugging',2,'https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/bsm/configuration/15-1s/bsm-troubleshooting.html'),
 '2.2.5':('logging.trap_severity','informational',6,'https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/bsm/configuration/15-1s/bsm-troubleshooting.html'),
}
RANKS=('emergencies','alerts','critical','errors','warnings','notifications','informational','debugging')
# Missing explicit objects may be evaluated only with per-control coverage.
ABSENCE={'2.1.1.1.1':('identity','hostname'),'2.1.1.1.2':('identity','domain_name'), '2.2.4':('logging','destinations'),'2.2.6':('logging','timestamps'),'2.3.2':('ntp','servers'),'2.2.7':('logging','source_interface'),'2.4.3':('ntp','source_interface')}

def get(obj,*keys):
    for k in keys: obj=(obj or {}).get(k)
    return obj

def default_approvals(doc, data):
    if data is None: return {}
    if not isinstance(data,dict) or set(data)!={'snapshot_sha256','platform','software_version','os_family','reviewer','approvals'}: raise ValueError('Invalid default approval document')
    if data['snapshot_sha256']!=digest(doc): raise ValueError('Default approval snapshot mismatch')
    dev=doc['device']
    if not dev.get('platform') or data['platform']!=dev['platform'] or data['software_version']!=dev.get('software_version') or data['os_family']!='ios' or not re.fullmatch(r'15\..+',str(data['software_version'])): raise ValueError('Exact IOS platform/version must match canonical IR')
    if not isinstance(data['reviewer'],str) or not data['reviewer'].strip() or not isinstance(data['approvals'],dict): raise ValueError('Missing reviewer')
    for cid,a in data['approvals'].items():
        if cid not in DEFAULTS or not isinstance(a,dict) or set(a)!={'source_url','scope_reviewed','absence_verified','cis_effective_value_accepted'}: raise ValueError('Unsupported default approval')
        if a['source_url']!=DEFAULTS[cid][3] or any(a[k] is not True for k in ('scope_reviewed','absence_verified','cis_effective_value_accepted')): raise ValueError('Incomplete default approval')
    return data['approvals']

def local_decisions(doc, covered):
    s=doc['system']; a=s['aaa']; mg=s['management']; sn=s['snmp']; nt=s['ntp']; log=s['logging']; interfaces=doc.get('interfaces') or []; out={}
    def put(cid,v,path): out[cid]=(v,path)
    users=a.get('local_users') or []
    if any(u.get('credential_configured') is False or (u.get('credential_configured') is True and str(u.get('credential_type') or '').startswith('password')) for u in users): put('1.4.3','FAIL','system.aaa.local_users')
    elif '1.4.3' in covered and users and all(u.get('credential_configured') is True and str(u.get('credential_type') or '').startswith('secret') for u in users): put('1.4.3','PASS','system.aaa.local_users')
    lines=[x for x in mg.get('lines') or [] if x['name'].lower().startswith('vty ')]
    indices=[]; valid=bool(lines)
    for l in lines:
        m=re.fullmatch(r'vty (\d+)(?: (\d+))?',l['name'].lower())
        if not m: valid=False; break
        lo=int(m[1]); hi=int(m[2] or m[1]);
        if hi<lo or hi>999: valid=False; break
        indices.extend(range(lo,hi+1))
    valid=valid and len(indices)==len(set(indices))
    if valid:
        vals=[l.get('allowed_transports') if l.get('transport_input_removed') is not True else None for l in lines]
        if any(v is not None and v!=['ssh'] for v in vals): put('1.2.2','FAIL','system.management.lines')
        elif '1.2.2' in covered and all(v==['ssh'] for v in vals): put('1.2.2','PASS','system.management.lines')
        if '1.2.5' in covered:
            refs=[l.get('access_list') for l in lines]; acls=doc['security'].get('acls') or []
            if all(r and len([x for x in acls if x['name']==r])==1 and any(x['name']==r and x.get('family')=='ipv4' and x.get('entries') for x in acls) for r in refs): put('1.2.5','PASS','system.management.lines + security.acls')
    communities=sn.get('communities') or []
    for cid,weak in [('1.5.2','private'),('1.5.3','public')]:
        if any(c.get('weak_default_kind')==weak for c in communities): put(cid,'FAIL','system.snmp.communities')
        elif cid in covered and all(c.get('weak_default_kind') in ('private','public') or c.get('default_name_classification_verified') is True for c in communities): put(cid,'PASS','system.snmp.communities')
    if any(c.get('access')=='rw' for c in communities): put('1.5.4','FAIL','system.snmp.communities')
    elif '1.5.4' in covered and all(c.get('access')=='ro' for c in communities): put('1.5.4','PASS','system.snmp.communities')
    if sn.get('enabled') is False and not any(sn.get(k) for k in ('communities','hosts','groups','users')): put('1.5.1','PASS','system.snmp.enabled')
    if sn.get('snmp_traps_enabled') is not None: put('1.5.8','PASS' if sn['snmp_traps_enabled'] else 'FAIL','system.snmp.snmp_traps_enabled')
    if sn.get('hosts'): put('1.5.7','PASS','system.snmp.hosts')
    if any(k.get('secret_configured') is True for k in nt.get('authentication_keys') or []): put('2.3.1.2','PASS','system.ntp.authentication_keys')
    if any(i.get('kind')=='tunnel' for i in interfaces): put('3.1.3','FAIL','interfaces')
    elif '3.1.3' in covered and interfaces and all(i.get('kind') not in (None,'unknown') for i in interfaces): put('3.1.3','PASS','interfaces')
    if any(i.get('kind')=='loopback' and get(i,'ipv4','addresses') for i in interfaces): put('2.4.1','PASS','interfaces')
    elif '2.4.1' in covered and not any(i.get('kind')=='loopback' for i in interfaces): put('2.4.1','FAIL','interfaces')
    for cid,keys in ABSENCE.items():
        if cid in covered and get(s,*keys) in (None,[]): put(cid,'FAIL','system.'+'.'.join(keys))
    return out

def run_final(ir,*,partial_config=True,attestation=None,defaults=None,operational=None,now=None):
    if type(partial_config) is not bool: raise ValueError('partial_config must be boolean')
    doc=prepare_snapshot(ir); covered,scope,approved=attest(doc,attestation); covered=covered if not partial_config else set()
    approvals=default_approvals(doc,defaults)
    if operational is not None:
        if not isinstance(operational,dict) or set(operational)!={'snapshot_sha256','collected_at','outputs'} or operational['snapshot_sha256']!=digest(doc): raise ValueError('Invalid operational evidence binding')
        collected=datetime.fromisoformat(operational['collected_at'])
    else: collected=None
    base=review_v3(doc,partial_config=partial_config,attestation=attestation)
    obs=EffectiveValuesResolver().resolve(doc,partial_config=partial_config,verified_scope=scope,approved_exceptions=sorted(approved),outputs=operational['outputs'] if operational else None,collected_at=collected,now=now)
    facts=(obs.get('evidence') or {}).get('facts',{}); direct=local_decisions(doc,covered); registry=Registry(); rows=[]
    # Independently distinguish configured facts, operational facts and reviewed defaults.
    ssh=doc['system']['management']['ssh']; log=doc['system']['logging']; sn=doc['system']['snmp'];
    opfields={'2.1.1.1.3':(ssh.get('rsa_modulus_bits'),lambda v:v>=2048),'2.1.1.1.4':(ssh.get('timeout_seconds'),lambda v:0<v<=60),'2.1.1.1.5':(ssh.get('authentication_retries'),lambda v:0<v<=3),'2.1.1.2':(str(ssh['version']) if ssh.get('version') is not None else None,lambda v:v=='2'),'2.2.1':(log.get('enabled'),lambda v:v is True)}
    for original in base['controls']:
        r=dict(original); cid=r['cis_id']; r['v3_candidate']=r['candidate_verdict']; ob=obs['controls'][cid]; app=ob['applicability']['status']; r['applicability']=app; r['evidence_origin']='REVIEWED_CANDIDATE' if r['candidate_verdict']!='UNKNOWN' else 'INSUFFICIENT_EVIDENCE'; r['default_source']=None; r['effective_default']=None; r['registry_ir_paths']=registry.get(cid)['ir_paths']
        def decide(v,reason,origin,path=None,blockers=()):
            r.update(candidate_verdict=v,reason_code=reason,evidence_origin=origin,guard_blockers=list(blockers));
            if path: r['review_evidence_path']=path
        if app=='CONFLICT' or any(o['status']=='CONFLICT' for o in ob['observations']) or (cid=='1.5.1' and sn.get('enabled') is False and any(sn.get(k) for k in ('communities','hosts','groups','users'))):
            decide('UNKNOWN','EVIDENCE_CONFLICT','CONFLICT',blockers=['EVIDENCE_CONFLICT'])
        elif app=='NOT_APPLICABLE':
            decide('NOT_APPLICABLE','REVIEWED_SCOPE_EXCEPTION','OPERATOR_ATTESTED_SCOPE')
        elif app!='APPLICABLE':
            decide('UNKNOWN','APPLICABILITY_UNVERIFIED','INSUFFICIENT_EVIDENCE',blockers=['APPLICABILITY_UNVERIFIED'])
        else:
            if cid in direct:
                v,path=direct[cid]
                if r['candidate_verdict'] in ('UNKNOWN',v): decide(v,'FINAL_SCOPED_PREDICATE','OPERATOR_ATTESTED_INVENTORY' if cid in covered else 'EXPLICIT_IR',path)
                else: decide('UNKNOWN','PREDICATE_CONFLICT','CONFLICT',blockers=['PREDICATE_CONFLICT'])
            fact=facts.get(FACTS.get(cid),{})
            if cid in opfields and fact.get('status') in ('OBSERVED','CONFLICT','CONFLICT_OR_INVALID'):
                configured,pred=opfields[cid]; val=fact.get('value')
                if fact['status']!='OBSERVED' or (configured is not None and configured!=val): decide('UNKNOWN','CONFIG_OPERATIONAL_CONFLICT','CONFLICT',blockers=['CONFIG_OPERATIONAL_CONFLICT'])
                else: decide('PASS' if pred(val) else 'FAIL','OPERATIONAL_VALUE','OPERATIONAL_OBSERVATION',fact['command'])
            elif cid in approvals and cid in covered and r['candidate_verdict']=='UNKNOWN' and r['evidence_origin']!='CONFLICT' and (not operational or (obs.get('evidence') or {}).get('hostname_verified') and (obs.get('evidence') or {}).get('fresh_24h')):
                path,value,limit,source=DEFAULTS[cid]
                if get(doc['system'],*path.split('.')) is None:
                    v=('PASS' if 0<value<=limit else 'FAIL') if type(value) is int else ('PASS' if (RANKS.index(value)<=limit if cid=='2.2.3' else RANKS.index(value)>=limit) else 'FAIL')
                    decide(v,'REVIEWED_DEFAULT','OPERATOR_ATTESTED_DOCUMENTED_DEFAULT','system.'+path); r['default_source']=source; r['effective_default']=value
        r['final_verdict']=r['candidate_verdict']; r['guard_changed']=r['candidate_verdict']!=r['candidate_verdict_before_guard']; r['title']=registry.get(cid)['title']; r['cis_condition']=registry.get(cid)['cis_condition']; rows.append(r)
    if len(rows)!=87 or {r['cis_id'] for r in rows}!=set(registry.ids()) or any(r['final_verdict'] not in VERDICTS for r in rows): raise ValueError('Invalid coverage')
    def count(key): return {v:sum(r[key]==v for r in rows) for v in sorted(VERDICTS)}
    return dict(mode='FINAL_CLI_REVIEW',partial_config=partial_config,snapshot_sha256=digest(doc),automatic_application=False,verdict_changes_authorized=False,attestation_authenticated=False,manual_controls=sorted(MANUAL),controls=rows,summary=dict(baseline=count('baseline_verdict'),v1=count('previous_candidate'),v2=count('v2_candidate'),v3=count('v3_candidate'),final=count('final_verdict'),changes_vs_v3=sum(r['v3_candidate']!=r['final_verdict'] for r in rows),defaults_used=sum(r['default_source'] is not None for r in rows),transitions=dict(Counter(r['baseline_verdict']+'->'+r['final_verdict'] for r in rows)),remaining_blockers=dict(Counter(b for r in rows for b in r['guard_blockers']))))

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__); g=p.add_mutually_exclusive_group(required=True); g.add_argument('--config',type=Path); g.add_argument('--ir',type=Path); p.add_argument('--mode',choices=['partial','complete','both'],default='both'); p.add_argument('--out',type=Path,required=True); p.add_argument('--attestation',type=Path); p.add_argument('--defaults',type=Path); p.add_argument('--operational',type=Path); a=p.parse_args(argv)
    def load(path): return json.loads(path.read_text(encoding='utf-8-sig')) if path else None
    if a.config:
        from cli import normalize
        doc=normalize(a.config.read_text(encoding='utf-8-sig'))
    else: doc=load(a.ir)
    doc=prepare_snapshot(doc); att=load(a.attestation); defaults=load(a.defaults); op=load(a.operational)
    results={mode:run_final(doc,partial_config=mode=='partial',attestation=att,defaults=defaults,operational=op) for mode in (['partial','complete'] if a.mode=='both' else [a.mode])}
    a.out.mkdir(parents=True,exist_ok=False)
    keys=['cis_id','family','baseline_verdict','previous_candidate','v2_candidate','v3_candidate','final_verdict','applicability','reason_code','evidence_origin','review_evidence_path','effective_default','default_source','guard_blockers']
    for mode,result in results.items():
        (a.out/(mode+'.json')).write_text(json.dumps(result,indent=2,ensure_ascii=False)+'\n',encoding='utf-8')
        with (a.out/(mode+'.csv')).open('x',encoding='utf-8',newline='') as f:
            w=csv.DictWriter(f,fieldnames=keys,extrasaction='ignore'); w.writeheader(); w.writerows(result['controls'])
        print(mode,json.dumps(result['summary'],ensure_ascii=False))
    # Templates are intentionally unapproved, not evidence. Fill only after review.
    templates={
      'attestation.template.json':dict(snapshot_sha256=digest(doc),reviewer='',evidence_reference='',verified_inventory=[],verified_scope={},approved_exceptions=[]),
      'defaults.template.json':dict(snapshot_sha256=digest(doc),platform=doc['device'].get('platform'),software_version=doc['device'].get('software_version'),os_family='ios',reviewer='',approvals={}),
      'operational.template.json':dict(snapshot_sha256=digest(doc),collected_at=None,outputs={}),
      'default_catalog.json':{cid:dict(ir_path='system.'+path,value=value,source_url=url,activation='REQUIRES_INDEPENDENT_SCOPE_AND_CIS_REVIEW') for cid,(path,value,limit,url) in DEFAULTS.items()},
    }
    for name,obj in templates.items():
        (a.out/name).write_text(json.dumps(obj,indent=2,ensure_ascii=False)+'\n',encoding='utf-8')
    print('snapshot_sha256:',digest(doc)); return 0
if __name__=='__main__': raise SystemExit(main())
