"""Phase 2: consolidated evidence report, never a CIS verdict or production activation."""
import argparse,json,re
from pathlib import Path
from datetime import datetime
from collections import Counter
from .integration_contract import prepare_snapshot
from .cli_review_v3 import attest,digest
from .final_engine import default_approvals,DEFAULTS,get
from .effective_resolver import EffectiveValuesResolver
from .registry import Registry
from .numeric_resolver import LINE_KINDS

# Only typed, non-secret scalar paths. Collections are handled by scoped resolvers.
EXTRA={'2.1.1.1.2':('system.identity.domain_name',str,None),
       '2.1.1.1.3':('system.management.ssh.rsa_modulus_bits',int,'rsa_modulus_bits'),
       '2.1.1.2':('system.management.ssh.version',int,'ssh_version')}

def resolve_final(ir,*,partial_config=True,attestation=None,defaults=None,operational=None,now=None):
    doc=prepare_snapshot(ir); covered,scope,exceptions=attest(doc,attestation)
    approvals=default_approvals(doc,defaults)
    if type(partial_config) is not bool: raise ValueError('partial_config must be boolean')
    if partial_config: covered=set()
    opts={}
    if operational is not None:
        if not isinstance(operational,dict) or set(operational)!={'snapshot_sha256','collected_at','outputs'} or operational['snapshot_sha256']!=digest(doc): raise ValueError('Invalid operational binding')
        opts=dict(outputs=operational['outputs'],collected_at=datetime.fromisoformat(operational['collected_at']),now=now)
    s=doc['system']; lines=s['management'].get('lines') or []; users=s['aaa'].get('local_users') or []
    scopes={}; overlap=set(); occupied={}
    for l in lines:
        m=re.fullmatch(r'(con|console|aux|tty|vty)\s+(\d+)(?:\s+(\d+))?',l['name'].lower())
        if not m: continue
        kind='con' if m[1]=='console' else m[1]; lo=int(m[2]); hi=int(m[3] or m[2]); seen=occupied.setdefault(kind,set())
        if hi<lo or hi>999 or seen.intersection(range(lo,hi+1)): overlap.add(kind)
        if 0<=lo<=hi<=999: seen.update(range(lo,hi+1))
    for cid,kind in LINE_KINDS.items():
        names=[l['name'] for l in lines if re.match(r'^(?:con|console)\s' if kind=='con' else '^'+kind+r'\s',l['name'],re.I)]
        if names: scopes[cid]=list(dict.fromkeys(names))
    if users: scopes['1.2.1']=list(dict.fromkeys(u['username'] for u in users))
    communities=s['snmp'].get('communities') or []
    if communities: scopes['1.5.4']=list(range(len(communities)))
    inheritance=[]; dependencies=[]
    for l in lines:
        if re.match(r'^(con|console|vty|tty)\s',l['name'],re.I):
            inheritance.append(dict(protocol='aaa',scope={'line':l['name']},parameter='method_list',local_scope_verified=False))
        if l.get('access_list'): dependencies.append(dict(dependency='snmp_acl',scope={'acl':l['access_list']},inventory_verified=False))
    for n in s['ntp'].get('servers') or []:
        if type(n.get('authentication_key_id')) is int: dependencies.append(dict(dependency='ntp_trusted_key',scope={'key_id':n['authentication_key_id']},inventory_verified='2.3.1.4' in covered))
    for service in ('logging','ntp'):
        val=s[service].get('source_interface')
        if isinstance(val,str) and val: dependencies.append(dict(dependency='source_interface',scope={'interface':val},inventory_verified=False))
    report=EffectiveValuesResolver().resolve(doc,partial_config=partial_config,os_family_attested='ios' if approvals else None,verified_scope=scope,approved_exceptions=sorted(exceptions),scopes=scopes,inheritance_requests=inheritance,dependency_requests=dependencies,**opts)
    facts=(report.get('evidence') or {}).get('facts',{})
    for cid,row in report['controls'].items():
        if cid in EXTRA:
            path,typ,fkey=EXTRA[cid]; val=get(doc,*path.split('.')); fact=facts.get(fkey,{})
            status='IR_VALUE_OBSERVED' if type(val) is typ and val!='' else 'UNKNOWN'; eff=val if status=='IR_VALUE_OBSERVED' else None
            if fact.get('status')=='OBSERVED':
                op=fact['value']; compare=str(val) if cid=='2.1.1.2' and val is not None else val
                if val is not None and compare!=op: status='CONFLICT'; eff=None
                else: status='OPERATIONAL_OBSERVED'; eff=op
            elif fact.get('status') in ('CONFLICT','CONFLICT_OR_INVALID'): status='CONFLICT'; eff=None
            row['observations']=[dict(ir_path=path,configured_value=val,effective_value=eff,status=status,blockers=[] if eff is not None else ['VALUE_UNVERIFIED'],automatic_application=False)]
        for ob in row['observations']:
            ob['default_source']=None
            if row['applicability']['status']=='CONFLICT' or LINE_KINDS.get(cid) in overlap:
                ob.update(status='CONFLICT',effective_value=None,blockers=['SCOPE_CONFLICT'])
            elif cid in approvals and cid in covered and row['applicability']['status']=='APPLICABLE' and ob['status']=='DEFAULT_BLOCKED' and not report['context']['conflicts'] and operational is None:
                path,value,_,url=DEFAULTS[cid]
                # No inference from SSH timeout unless explicit SSH configuration exists.
                if cid=='2.1.1.1.4' and s['management']['ssh'].get('version') is None: continue
                if get(s,*path.split('.')) is None:
                    ob.update(status='ATTESTED_DEFAULT_OBSERVED',effective_value=value,default_source=url,blockers=[])
    report.update(mode='CONSOLIDATED_EVIDENCE_ONLY',snapshot_sha256=digest(doc),attestation_authenticated=False,verdict_changes_authorized=False,overlapping_line_kinds=sorted(overlap))
    report['summary']={'controls':len(report['controls']),'observations':dict(Counter(o['status'] for r in report['controls'].values() for o in r['observations'])),'applicability':dict(Counter(r['applicability']['status'] for r in report['controls'].values()))}
    if set(report['controls'])!=set(Registry().ids()): raise ValueError('Coverage mismatch')
    return report

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__); g=p.add_mutually_exclusive_group(required=True); g.add_argument('--ir',type=Path); g.add_argument('--config',type=Path); p.add_argument('--mode',choices=['partial','complete','both'],default='both'); p.add_argument('--out',type=Path,required=True)
    for n in ('attestation','defaults','operational'): p.add_argument('--'+n,type=Path)
    a=p.parse_args(argv)
    def load(p): return json.loads(p.read_text(encoding='utf-8-sig')) if p else None
    if a.config:
        from cli import normalize
        ir=normalize(a.config.read_text(encoding='utf-8-sig'))
    else: ir=load(a.ir)
    results={m:resolve_final(ir,partial_config=m=='partial',attestation=load(a.attestation),defaults=load(a.defaults),operational=load(a.operational)) for m in (('partial','complete') if a.mode=='both' else (a.mode,))}
    a.out.mkdir(parents=True,exist_ok=False)
    for m,r in results.items():
        (a.out/(m+'.json')).write_text(json.dumps(r,indent=2,ensure_ascii=False)+'\n',encoding='utf-8'); print(m,json.dumps(r['summary']))
    return 0
if __name__=='__main__': raise SystemExit(main())
