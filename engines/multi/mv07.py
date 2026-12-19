"""Final qualification gate: no engine changes; missing Cisco is explicitly blocked."""
import argparse,csv,json,tarfile,hashlib
from pathlib import Path
from collections import Counter
from mv06c import evaluate
from mv06d import run
from reference.router_contract_v1 import RouterContractV1
ROOT=Path(__file__).resolve().parent
EXPECTED={'fortigate-compliant':(46,0,3,2,13),'fortigate-noncompliant':(2,40,0,9,13),'juniper-junos-compliant':(96,3,39,8,32),'juniper-junos-noncompliant':(16,36,30,64,32)}
STATES=('PASS','FAIL','NA','UNKNOWN','MANUAL')
def check(ok,msg):
    if not ok: raise RuntimeError(msg)
def validate(out, replay=None, wsl=None):
    out.mkdir(parents=True,exist_ok=True); replay=replay or out/'replay_d'
    if not (replay/'summary.json').exists():run(replay)
    refs=sorted(p for p in (ROOT/'results_mv06d').rglob('*') if p.suffix in ('.json','.csv'))
    for p in refs:check(p.read_bytes()==(replay/p.relative_to(ROOT/'results_mv06d')).read_bytes(),str(p))
    if wsl:
        with tarfile.open(wsl) as t:
            for p in refs:
                rel=p.relative_to(ROOT/'results_mv06d').as_posix(); matches=[m for m in t.getmembers() if m.isfile() and m.name.split('/',1)[-1]==rel];check(len(matches)==1,rel);check(t.extractfile(matches[0]).read()==p.read_bytes(),rel)
    profiles=json.loads((ROOT/'profiles_mv06c.json').read_text()); catalogue=json.loads((ROOT/'catalogue.json').read_text()); matrix=[]; detail=[]
    for name,expected in EXPECTED.items():
        text=(ROOT/'samples_mv06c'/(name+'.txt')).read_text(); q=profiles[name]['enriched']; vendor=q['c']['vendor']; cv='fortigate' if vendor=='fortinet' else 'juniper-junos'
        ir,diag,rows=evaluate(text,q['cd'],q.get('b'),q.get('a'),q['c']); RouterContractV1.model_validate(ir)
        ref=ROOT/'results_mv06c'/name
        check(ir==json.loads((ref/'enriched_normalized.json').read_text()),name+' IR');check(json.loads(json.dumps(diag))==json.loads((ref/'enriched_diagnostics.json').read_text()),name+' diagnostics')
        check(rows==json.loads((replay/name/'actual_static.json').read_text()),name+' static')
        ids=[r['id'] for r in rows]; cat=[r['id'] for r in catalogue if r['vendor']==cv and r['official_candidate']];check(len(ids)==len(set(ids)) and set(ids)==set(cat),name+' catalogue')
        counts=Counter(r['verdict'] for r in rows);check(tuple(counts[s] for s in STATES)==expected,name+' counts')
        for r in rows:check(r['verdict'] in STATES and bool(r['reason']) and bool(r['reference']),name+' traceability');detail.append({'sample':name,**{k:r[k] for k in ('id','title','verdict','reason','reference')}})
        strict=evaluate(text);check(strict==evaluate(text,None,None,None,None),name+' strict')
        if 'noncompliant' not in name:
            unknown={r['id'] for r in rows if r['verdict']=='UNKNOWN'}
            for kind,state in [('empty','UNKNOWN'),('positive','PASS'),('negative','FAIL'),('partial','UNKNOWN'),('na',None)]:
                report=json.loads((replay/name/(kind+'_candidate.json')).read_text());check(report['mode']=='LAB_SYNTHETIC' and report['actual_verdicts_unchanged'] and not report['evidence_truth_independently_verified'],name+' evidence mode');rr=report['results'];check({r['id'] for r in rr}==unknown and len(rr)==len(unknown),name+' evidence coverage')
                for r in rr:check(r['actual_audit_verdict']==r['static_verdict']=='UNKNOWN' and r['qualification']=='HYPOTHETICAL_SYNTHETIC_ONLY' and (r['candidate_verdict']==state if state else r['candidate_verdict'] in ('PASS','NA')),name+' evidence separation')
        matrix.append({'sample':name,'vendor':vendor,**{s:counts[s] for s in STATES},'total':len(rows),'status':'PASS_SOFTWARE_FIXTURE'})
    for fn,data in [('matrix.csv',matrix),('verdicts.csv',detail)]:
        with (out/fn).open('w',newline='',encoding='utf8') as f:w=csv.DictWriter(f,fieldnames=list(data[0]));w.writeheader();w.writerows(data)
    summary={'status':'PARTIAL_BLOCKED_CISCO','juniper_fortinet':'PASS_SOFTWARE_FIXTURES','cisco_ios_ndts_vpn':'NOT_RUN_SOURCE_MISSING','mixed_topologies':'EXCLUDED','real_equipment':'NOT_VALIDATED','static_evaluations':len(detail),'mv06d_artifacts_identical':len(refs),'wsl_archive_compared':bool(wsl),'matrix':matrix}
    (out/'summary.json').write_text(json.dumps(summary,indent=2)+'\n');print(json.dumps(summary,indent=2));return summary
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--out',type=Path,required=True);p.add_argument('--replay',type=Path);p.add_argument('--wsl',type=Path);a=p.parse_args();validate(a.out,a.replay,a.wsl)
