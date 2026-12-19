"""Phase 5.10 initial CLI review; no production or default activation."""
import argparse, csv, json, hashlib, ipaddress
from collections import Counter
from pathlib import Path
from .integration_contract import prepare_snapshot, VERDICTS
from .verdict_guard import evaluate_guarded_candidates
from .effective_resolver import EffectiveValuesResolver


def ip_present(items):
    for item in items or []:
        try:
            ipaddress.ip_address(item.get('address'))
            return True
        except (ValueError, TypeError):
            continue
    return False

def explicit_decisions(doc):
    s=doc['system']; identity=s['identity']; log=s['logging']; ntp=s['ntp']
    decisions={}
    def put(cid, verdict, path): decisions[cid]=(verdict,path)
    for cid,key in [('2.1.1.1.1','hostname'),('2.1.1.1.2','domain_name')]:
        if isinstance(identity.get(key),str) and identity[key].strip(): put(cid,'PASS','system.identity.'+key)
    if log.get('buffered_enabled') is False: put('2.2.2','FAIL','system.logging.buffered_enabled')
    elif log.get('buffered_enabled') is True and type(log.get('buffer_size_bytes')) is int and log['buffer_size_bytes']>0: put('2.2.2','PASS','system.logging.buffer_size_bytes')
    if ip_present(log.get('destinations')): put('2.2.4','PASS','system.logging.destinations')
    if any(t.get('category')=='debug' and t.get('format')=='datetime' for t in log.get('timestamps') or []): put('2.2.6','PASS','system.logging.timestamps')
    if ip_present(ntp.get('servers')): put('2.3.2','PASS','system.ntp.servers')
    for cid,kind in [('1.3.1','exec'),('1.3.2','login'),('1.3.3','motd')]:
        matches=[b for b in identity.get('banners') or [] if b['type']==kind]
        if len(matches)==1 and type(matches[0].get('text_present')) is bool:
            put(cid,'PASS' if matches[0]['text_present'] else 'FAIL','system.identity.banners')
    route=s['ip_services'].get('source_routing')
    if type(route) is bool: put('3.1.1','FAIL' if route else 'PASS','system.ip_services.source_routing')
    return decisions

def review(ir, *, partial_config=True):
    doc=prepare_snapshot(ir)
    prior=evaluate_guarded_candidates(doc,partial_config=partial_config)
    evidence=EffectiveValuesResolver().resolve(doc,partial_config=partial_config)
    decisions=explicit_decisions(doc)
    rows=[]
    for source in prior['controls']:
        r=dict(source); cid=r['cis_id']; old=r['candidate_verdict']; r['previous_candidate']=old; r['review_evidence_path']=None
        obs=evidence['controls'][cid]['observations']
        # Only restore reviewed static predicates, never override a conflict or known verdict.
        if cid in decisions and old=='UNKNOWN' and r['applicability']=='APPLICABLE' and not any(o['status']=='CONFLICT' for o in obs) and set(r['guard_blockers']) <= {'PREDICATE_REVIEW_REQUIRED','LEGACY_PARTIAL_PREDICATE_REUSED'}:
            value,path=decisions[cid]; r.update(candidate_verdict=value,reason_code='REVIEWED_EXPLICIT_STATIC',guard_blockers=[],review_evidence_path=path,guard_changed=value!=r['candidate_verdict_before_guard'])
        rows.append(r)
    def counts(key): return {v:sum(r[key]==v for r in rows) for v in sorted(VERDICTS)}
    return {'mode':'CLI_REVIEW_ONLY','partial_config':partial_config,'automatic_application':False,'verdict_changes_authorized':False,'snapshot_sha256':hashlib.sha256(json.dumps(doc,sort_keys=True).encode()).hexdigest(),'summary':{'baseline':counts('baseline_verdict'),'previous_candidate':counts('previous_candidate'),'reviewed_candidate':counts('candidate_verdict'),'restored':sum(r['previous_candidate']!=r['candidate_verdict'] for r in rows),'remaining_blockers':dict(Counter(b for r in rows for b in r['guard_blockers'])),'transitions':dict(Counter(r['baseline_verdict']+'->'+r['candidate_verdict'] for r in rows))},'controls':rows}

def main(argv=None):
    p=argparse.ArgumentParser(); g=p.add_mutually_exclusive_group(required=True); g.add_argument('--config',type=Path); g.add_argument('--ir',type=Path); p.add_argument('--out',type=Path,required=True); p.add_argument('--mode',choices=['partial','complete','both'],default='both'); a=p.parse_args(argv)
    if a.config:
        from cli import normalize
        doc=normalize(a.config.read_text(encoding='utf-8-sig'))
    else: doc=json.loads(a.ir.read_text(encoding='utf-8-sig'))
    doc=prepare_snapshot(doc)
    a.out.mkdir(parents=True,exist_ok=True)
    for mode in (['partial','complete'] if a.mode=='both' else [a.mode]):
        result=review(doc,partial_config=mode=='partial'); prefix=a.out/mode
        with prefix.with_suffix('.json').open('x',encoding='utf-8') as f: json.dump(result,f,indent=2,ensure_ascii=False)
        keys=['cis_id','family','baseline_verdict','previous_candidate','candidate_verdict','reason_code','applicability','review_evidence_path','guard_blockers']
        with prefix.with_suffix('.csv').open('x',encoding='utf-8',newline='') as f:
            w=csv.DictWriter(f,fieldnames=keys,extrasaction='ignore'); w.writeheader(); w.writerows(result['controls'])
        print(mode,json.dumps(result['summary'],ensure_ascii=False))
    return 0

if __name__=='__main__': raise SystemExit(main())
