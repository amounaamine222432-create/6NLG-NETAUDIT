#!/usr/bin/env python3
"""Independent reconstruction campaign. No changes to merge or audit engines."""
import argparse, csv, hashlib, json, os, time
from collections import Counter
from pathlib import Path
from config_merger.engine import parse, merge, same

ROOT=Path(__file__).resolve().parent
V=('PASS','FAIL','UNKNOWN','NOT_APPLICABLE')
def sha(b): return hashlib.sha256(b).hexdigest()
def dump(p,v): p.write_text(json.dumps(v,ensure_ascii=False,indent=2,allow_nan=False)+'\n',encoding='utf8')
def csvout(p, rows, fields):
    with p.open('w',encoding='utf-8-sig',newline='') as f:
        w=csv.DictWriter(f,fieldnames=fields); w.writeheader(); w.writerows({k:r.get(k) for k in fields} for r in rows)
def split(text):
    # Keep contiguous top-level subtrees intact; no command is fabricated.
    nodes=parse(text,'reference').children
    if len(nodes)<2: raise ValueError('Fewer than two top-level objects; no nontrivial split')
    lines=text.splitlines(keepends=True); cut=nodes[len(nodes)//2].line-1
    return ''.join(lines[:cut]), ''.join(lines[cut:])
def audit(ir,mode):
    from cisco_defaults.verdicts_final import run
    from audit_cli import check
    r=run(ir,partial_config=mode=='partial',declare_complete=mode!='partial',assume_ios15_defaults=mode=='defaults');check(r);return r

def rows(r): return {x['cis_id']:x for x in r['controls']}
def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--out',type=Path,required=True);p.add_argument('--structural-only',action='store_true');a=p.parse_args(argv)
    manifest_path=ROOT/'phase5_validation/oracles.json'; manifest=json.loads(manifest_path.read_text()); cases=[c for c in manifest['cases'] if c['group'] in ('new','historical')]
    if len(cases)!=70 or len({c['id'] for c in cases})!=70: raise ValueError('Expected 70 unique CFG scenarios')
    if not a.structural_only:
        from cli import normalize
        from cisco_defaults.registry import Registry
        ids=set(Registry().ids())
        if len(ids)!=87: raise ValueError('Expected 87 controls')
    os.umask(0o077);a.out.mkdir(parents=True,exist_ok=False)
    summaries=[]; comparisons=[]; na=[]; unknown=[]; oracle=[]
    for c in cases:
        t=time.monotonic(); cid=c['id']; mode=c['mode']; path=(manifest_path.parent/c['input']).resolve(); d=a.out/cid;d.mkdir()
        s={'case':cid,'group':c['group'],'mode':mode,'status':'ERROR','ast_equal':None,'ir_equal':None,'idempotent':None,'strict_matches':0,'conditional_matches':0,'comparisons':0,'conflicts':0}
        try:
            if manifest_path.parent not in path.parents: raise ValueError('Input outside corpus')
            raw=path.read_bytes();s['input_sha256']=sha(raw)
            if sha(raw)!=c['sha256']:raise ValueError('Input hash mismatch')
            text=raw.decode('utf-8-sig');(d/'reference.cfg').write_text(text)
            ref=None
            if not a.structural_only:
                refir=normalize(text);ref=audit(refir,mode);dump(d/'reference_ir.json',refir);dump(d/'reference_audit.json',ref)
                for k,v in c['expected'].items():
                    actual=rows(ref)[k]['conditional_status'];oracle.append({'case':cid,'cis_id':k,'expected':v,'reference':actual,'merged':None,'basis':c['basis']})
            try: initial,extra=split(text)
            except ValueError as e:
                s.update(status='UNSPLITTABLE',error=str(e));continue
            (d/'initial.cfg').write_text(initial);(d/'supplement.cfg').write_text(extra)
            if not a.structural_only:
                initialir=normalize(initial);before=audit(initialir,'partial');dump(d/'initial_ir.json',initialir);dump(d/'initial_audit.json',before)
            m=merge(initial,[extra]);dump(d/'merge_report.json',m);s['conflicts']=len(m['conflicts'])
            if m['merged'] is None:s['status']='BLOCKED';continue
            cfg=m['merged'];(d/'merged.cfg').write_text(cfg)
            s['ast_equal']=same(parse(text,'ref'),parse(cfg,'merged'))
            again=merge(cfg,[extra]);s['idempotent']=again['merged'] is not None and same(parse(cfg,'merged'),parse(again['merged'],'again'))
            if a.structural_only:
                s['status']='STRUCTURAL_OK' if s['ast_equal'] and s['idempotent'] else 'DIVERGENCE';continue
            mir=normalize(cfg);after=audit(mir,mode);dump(d/'merged_ir.json',mir);dump(d/'merged_audit.json',after)
            # Exact normalized business IR comparison, no silent ignored paths.
            s['ir_equal']=refir==mir
            rr,bb,aa=rows(ref),rows(before),rows(after)
            if set(rr)!=ids or set(bb)!=ids or set(aa)!=ids:raise ValueError('Control coverage mismatch')
            s['comparisons']=87
            for k in sorted(ids):
                r,b,x=rr[k],bb[k],aa[k]
                row=dict(case=cid,mode=mode,cis_id=k,initial_strict=b['status'],reference_strict=r['status'],merged_strict=x['status'],reference_conditional=r['conditional_status'],merged_conditional=x['conditional_status'],strict_match=r['status']==x['status'],conditional_match=r['conditional_status']==x['conditional_status'],reason=x.get('conditional_reason'),source=x.get('conditional_source'),assumptions=x.get('assumptions'),applicability=x.get('applicability'))
                comparisons.append(row);s['strict_matches']+=row['strict_match'];s['conditional_matches']+=row['conditional_match']
                if x['conditional_status']=='NOT_APPLICABLE':na.append(dict(row,reference_disagrees=r['conditional_status']!='NOT_APPLICABLE',oracle=c['expected'].get(k),oracle_disagrees=k in c['expected'] and c['expected'][k]!='NOT_APPLICABLE'))
                if x['conditional_status']=='UNKNOWN':unknown.append(row)
            for o in oracle:
                if o['case']==cid:o['merged']=aa[o['cis_id']]['conditional_status']
            s['status']='PASS' if s['ast_equal'] and s['ir_equal'] and s['idempotent'] and s['strict_matches']==87 and s['conditional_matches']==87 else 'DIVERGENCE'
        except Exception as e:s.update(status='ERROR',error=f'{type(e).__name__}: {e}')
        finally:
            s['seconds']=round(time.monotonic()-t,4);summaries.append(s);dump(d/'case.json',s);print(cid,s['status'],flush=True)
    fields=['case','mode','cis_id','initial_strict','reference_strict','merged_strict','reference_conditional','merged_conditional','strict_match','conditional_match','reason','source','assumptions','applicability']
    csvout(a.out/'comparisons.csv',comparisons,fields);csvout(a.out/'unknown.csv',unknown,fields);csvout(a.out/'not_applicable.csv',na,fields+['reference_disagrees','oracle','oracle_disagrees']);csvout(a.out/'oracle.csv',oracle,['case','cis_id','expected','reference','merged','basis'])
    csvout(a.out/'cases.csv',summaries,list(dict.fromkeys(k for s in summaries for k in s)))
    report={'structural_only':a.structural_only,'manifest_sha256':sha(manifest_path.read_bytes()),'cases':len(cases),'status_counts':dict(Counter(s['status'] for s in summaries)),'potential_comparisons':2*87*len(cases),'executed_comparisons':2*sum(s['comparisons'] for s in summaries),'strict_matches':sum(s['strict_matches'] for s in summaries),'conditional_matches':sum(s['conditional_matches'] for s in summaries),'na_reference_disagreements':sum(n['reference_disagrees'] for n in na),'na_oracle_disagreements':sum(n['oracle_disagrees'] for n in na),'na_oracle_covered':sum(n['oracle'] is not None for n in na),'na_total':len(na),'unknown_total':len(unknown),'transitions_initial_strict_to_merged_conditional':dict(Counter(r['initial_strict']+' -> '+r['merged_conditional'] for r in comparisons)),'limitations':['Reference is the same engine, not independent ground truth.','Completeness/defaults only from archived scenario manifest; initial fragment always partial.','One contiguous split per configuration; blocked/unsplittable cases are not successes.','N/A disagreements with targeted oracles are flags, not proof of universal correctness.','No artificial N/A or UNKNOWN changes.']}
    dump(a.out/'summary.json',report);print(json.dumps(report,indent=2,ensure_ascii=False));return 0 if all(s['status'] in ('PASS','STRUCTURAL_OK') for s in summaries) else 1
if __name__=='__main__':raise SystemExit(main())
