"""Additive CLI review. No default or production activation.
Attestations are operator claims tied to a snapshot, not independently authenticated.
"""
import argparse, csv, json, hashlib, re
from pathlib import Path
from collections import Counter
from .cli_review import review
from .integration_contract import prepare_snapshot, VERDICTS
from .verdict_guard import evaluate_guarded_candidates
from .applicability_resolver import CONDITIONAL, SCOPES
from .family_candidates import IDS

AAA_ABSENCE={'1.1.3':('authentication_method_lists','enable'), **{f'1.1.{i}':('accounting_method_lists',s) for i,s in zip(range(7,12),('commands','connection','exec','network','system'))}}
COVERAGE=set(IDS)|set(AAA_ABSENCE)|{'1.1.2','1.1.4','1.1.6'}

def digest(doc):
    return hashlib.sha256(json.dumps(doc,sort_keys=True).encode()).hexdigest()

def attest(doc,a):
    if a is None: return set(),{},set()
    if not isinstance(a,dict) or set(a)!={'snapshot_sha256','reviewer','evidence_reference','verified_inventory','verified_scope','approved_exceptions'}: raise ValueError('Invalid attestation fields')
    if a['snapshot_sha256']!=digest(doc): raise ValueError('Attestation snapshot mismatch')
    if any(not isinstance(a[k],str) or not a[k].strip() for k in ('reviewer','evidence_reference')): raise ValueError('Reviewer and evidence reference required')
    for k,allowed in [('verified_inventory',COVERAGE),('approved_exceptions',CONDITIONAL)]:
        if not isinstance(a[k],list) or any(not isinstance(x,str) or x not in allowed for x in a[k]) or len(set(a[k]))!=len(a[k]): raise ValueError('Invalid '+k)
    scope=a['verified_scope']
    if not isinstance(scope,dict) or any(k not in SCOPES or type(v) is not bool for k,v in scope.items()): raise ValueError('Invalid scope')
    return set(a['verified_inventory']),scope,set(a['approved_exceptions'])

def decisions(doc,covered):
    s=doc['system']; aaa=s['aaa']; lines=s['management'].get('lines') or []; auth=aaa.get('authentication_method_lists') or []; out={}
    def put(cid,v,path): out[cid]=(v,path)
    def good_local(entry):
        return entry.get('local_setting')=='configured' and bool(entry.get('methods')) and all(m['method'] in ('local','local-case') for m in entry['methods'])
    def unique_login(name):
        items=[x for x in auth if x['service']=='login' and x['name']==name]
        return len(items)==1 and good_local(items[0])
    if aaa.get('enabled') is True:
        if any(unique_login(x['name']) for x in auth if x['service']=='login'): put('1.1.2','PASS','system.aaa.authentication_method_lists')
        elif '1.1.2' in covered and not any(x['service']=='login' for x in auth): put('1.1.2','FAIL','system.aaa.authentication_method_lists')
        con=[x for x in lines if re.fullmatch(r'(?:con|console) 0',x['name'].lower())]
        def line_ok(x):
            a=x.get('authentication') or {}; return a.get('method')=='aaa' and unique_login(a.get('method_list'))
        if len(con)==1 and line_ok(con[0]): put('1.1.4','PASS','system.management.lines + system.aaa.authentication_method_lists')
        vty=[x for x in lines if x['name'].lower().startswith('vty ')]
        # Only disjoint, well-formed ranges, not overlapping override semantics.
        indices=[]; valid=True
        for x in vty:
            m=re.fullmatch(r'vty (\d+)(?: (\d+))?',x['name'].lower())
            if not m: valid=False; break
            lo=int(m[1]); hi=int(m[2] or m[1]);
            if hi<lo or hi>999: valid=False; break
            indices.extend(range(lo,hi+1))
        valid=valid and bool(indices) and len(set(indices))==len(indices)
        if valid and '1.1.6' in covered and all(line_ok(x) for x in vty): put('1.1.6','PASS','system.management.lines + system.aaa.authentication_method_lists')
        for cid,(field,service) in AAA_ABSENCE.items():
            matches=[x for x in aaa.get(field) or [] if x['service']==service and (cid!='1.1.3' or x['name']=='default') and (cid!='1.1.7' or x.get('privilege_level')==15)]
            if cid in covered and not matches: put(cid,'FAIL','system.aaa.'+field)
            if cid=='1.1.3' and len(matches)==1 and matches[0].get('local_setting')=='configured' and matches[0].get('methods') and all(m['method']=='enable' for m in matches[0]['methods']): put(cid,'PASS','system.aaa.'+field)
    acls=doc['security'].get('acls') or []; refs={x.get('access_list') for x in lines if x['name'].lower().startswith('vty ') and x.get('access_list')}
    def acl_ok(ref):
        matches=[x for x in acls if x['name']==ref]; return len(matches)==1 and matches[0].get('family')=='ipv4' and bool(matches[0].get('entries'))
    if any(acl_ok(r) for r in refs): put('1.2.4','PASS','system.management.lines + security.acls')
    for cid,kind in [('1.3.1','exec'),('1.3.2','login'),('1.3.3','motd')]:
        if cid in covered and not any(b['type']==kind for b in s['identity'].get('banners') or []): put(cid,'FAIL','system.identity.banners')
    if '1.4.1' in covered and aaa.get('enable_secret_configured') is None: put('1.4.1','FAIL','system.aaa.enable_secret_configured')
    ntp=s['ntp']; servers=[x for x in ntp.get('servers') or [] if x.get('association_type')!='peer']
    if '2.3.1.4' in covered and any(x.get('authentication_key_id') is None for x in servers): put('2.3.1.4','FAIL','system.ntp.servers')
    if '2.3.1.2' in covered and not ntp.get('authentication_keys'): put('2.3.1.2','FAIL','system.ntp.authentication_keys')
    if '2.3.1.3' in covered and not ntp.get('trusted_key_ids'): put('2.3.1.3','FAIL','system.ntp.trusted_key_ids')
    return out

def review_v3(ir,*,partial_config=True,attestation=None):
    doc=prepare_snapshot(ir); covered,scope,approved=attest(doc,attestation)
    # An attested scope can be used even for a fragment; absence of a command is
    # only inferred in complete mode with a specifically attested inventory.
    local_covered=covered if not partial_config else set()
    base=review(doc,partial_config=partial_config)
    scoped=evaluate_guarded_candidates(doc,partial_config=partial_config,verified_inventory=sorted(local_covered & IDS),verified_scope=scope,approved_exceptions=sorted(approved))
    by={r['cis_id']:r for r in scoped['controls']}; direct=decisions(doc,local_covered); out=[]
    for source in base['controls']:
        r=dict(source); cid=r['cis_id']; old=r['candidate_verdict']; sr=by[cid]; app=sr['applicability']; r['v2_candidate']=old; r['applicability']=app
        if app=='CONFLICT' or (app=='NOT_APPLICABLE' and old in ('PASS','FAIL')):
            r.update(candidate_verdict='UNKNOWN',reason_code='V3_SCOPE_CONFLICT',guard_blockers=['V3_SCOPE_CONFLICT'])
        elif old=='UNKNOWN' and app=='APPLICABLE' and cid in direct:
            v,path=direct[cid]; r.update(candidate_verdict=v,reason_code='V3_REVIEWED_STATIC_OR_ATTESTED',guard_blockers=[],review_evidence_path=path)
        elif old=='UNKNOWN' and sr['candidate_verdict']!='UNKNOWN':
            r.update(candidate_verdict=sr['candidate_verdict'],reason_code=sr['reason_code'],guard_blockers=sr['guard_blockers'])
        r['guard_changed']=r['candidate_verdict']!=r['candidate_verdict_before_guard']; out.append(r)
    def count(key): return {v:sum(r[key]==v for r in out) for v in sorted(VERDICTS)}
    base.update(mode='CLI_REVIEW_V3_ONLY',controls=out,attestation_supplied=attestation is not None,attestation_authenticated=False,defaults_activated=0,summary={'baseline':count('baseline_verdict'),'v1':count('previous_candidate'),'v2':count('v2_candidate'),'v3':count('candidate_verdict'),'changes_vs_v2':sum(r['v2_candidate']!=r['candidate_verdict'] for r in out),'remaining_blockers':dict(Counter(b for r in out for b in r['guard_blockers'])),'transitions':dict(Counter(r['baseline_verdict']+'->'+r['candidate_verdict'] for r in out))})
    return base

def main(argv=None):
    p=argparse.ArgumentParser(); g=p.add_mutually_exclusive_group(required=True); g.add_argument('--config',type=Path); g.add_argument('--ir',type=Path); p.add_argument('--mode',choices=['partial','complete','both'],default='both'); p.add_argument('--out',type=Path,required=True); p.add_argument('--attestation',type=Path); a=p.parse_args(argv)
    if a.config:
        from cli import normalize
        doc=normalize(a.config.read_text(encoding='utf-8-sig'))
    else: doc=json.loads(a.ir.read_text(encoding='utf-8-sig'))
    doc=prepare_snapshot(doc); att=json.loads(a.attestation.read_text(encoding='utf-8-sig')) if a.attestation else None
    a.out.mkdir(parents=True,exist_ok=True)
    for mode in (['partial','complete'] if a.mode=='both' else [a.mode]):
        result=review_v3(doc,partial_config=mode=='partial',attestation=att); prefix=a.out/mode
        with prefix.with_suffix('.json').open('x',encoding='utf-8') as f: json.dump(result,f,indent=2,ensure_ascii=False)
        keys=['cis_id','family','baseline_verdict','previous_candidate','v2_candidate','candidate_verdict','reason_code','applicability','review_evidence_path','guard_blockers']
        with prefix.with_suffix('.csv').open('x',encoding='utf-8',newline='') as f:
            w=csv.DictWriter(f,fieldnames=keys,extrasaction='ignore'); w.writeheader(); w.writerows(result['controls'])
        print(mode,json.dumps(result['summary'],ensure_ascii=False))
    print('snapshot_sha256:',digest(doc)); return 0
if __name__=='__main__': raise SystemExit(main())
