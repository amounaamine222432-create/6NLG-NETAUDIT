"""Merge raw configuration snapshots offline; optional existing CIS90 pipeline."""
import argparse, hashlib, json, os
from pathlib import Path
from .engine import merge

def dump(p,obj): p.write_text(json.dumps(obj,indent=2,ensure_ascii=False)+'\n',encoding='utf-8')
def sha(b): return hashlib.sha256(b).hexdigest()
def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--initial',type=Path,required=True);p.add_argument('--supplementary',type=Path,nargs='+',required=True);p.add_argument('--out',type=Path,required=True)
    p.add_argument('--audit',action='store_true');p.add_argument('--same-snapshot',action='store_true',help='Attest same device and state; not independently verified')
    p.add_argument('--declare-complete',action='store_true',help='Declare merged snapshot complete, never the initial fragment');p.add_argument('--defaults',action='store_true')
    a=p.parse_args(argv)
    if a.defaults and not a.declare_complete:p.error('--defaults requires --declare-complete')
    if a.audit and not a.same_snapshot:p.error('Audit requires --same-snapshot')
    if len(set(x.resolve() for x in [a.initial,*a.supplementary]))!=1+len(a.supplementary):p.error('Distinct input files required')
    try:
        raw=[x.read_bytes() for x in [a.initial,*a.supplementary]]
        result=merge(raw[0].decode('utf-8-sig'),[b.decode('utf-8-sig') for b in raw[1:]])
    except (OSError,UnicodeError,ValueError) as e:p.error(str(e))
    os.umask(0o077);a.out.mkdir(mode=0o700,parents=True,exist_ok=False)
    cfg=result.pop('merged'); report={'schema':'6nlg.cfg.merge.v1','input_sha256':[sha(b) for b in raw],'same_snapshot_declared':a.same_snapshot,'completeness_declared':a.declare_complete,'initial_completeness_declared':False,'status':'BLOCKED' if cfg is None else 'MERGED','events':result['events'],'conflict_count':len(result['conflicts']),'merged_sha256':sha(cfg.encode()) if cfg is not None else None}
    dump(a.out/'merge_report.json',report);dump(a.out/'conflicts.json',result['conflicts']);dump(a.out/'provenance.json',result['events'])
    if cfg is None: print('Fusion bloquée; consulter conflicts.json');return 2
    (a.out/'merged.cfg').write_text(cfg,encoding='utf-8')
    if a.audit:
        from cli import normalize
        from audit_cli import main as audit
        for name,text in [('initial',raw[0].decode('utf-8-sig')),('merged',cfg)]:
            ir=normalize(text);dump(a.out/(name+'_ir.json'),ir)
            args=['--ir',str(a.out/(name+'_ir.json')),'--mode','both','--out',str(a.out/('audit_'+name))]
            if name=='merged' and a.declare_complete:args+=['--declare-complete']
            if name=='merged' and a.defaults:args+=['--assume-ios15-defaults']
            audit(args)
        after_mode='complete' if a.declare_complete else 'partial'
        before=json.loads((a.out/'audit_initial/partial.json').read_text());after=json.loads((a.out/'audit_merged'/(after_mode+'.json')).read_text()); b={r['cis_id']:r for r in before['controls']}
        rows=[{'cis_id':r['cis_id'],'strict_before':b[r['cis_id']]['status'],'strict_after':r['status'],'conditional_before':b[r['cis_id']]['conditional_status'],'conditional_after':r['conditional_status']} for r in after['controls']]
        dump(a.out/'comparison.json',{'before_mode':'partial','after_mode':after_mode,'before':before['conditional_counts'],'after':after['conditional_counts'],'controls':rows})
    print(f'Fusion: {a.out}; {len(result["events"])} events');return 0
if __name__=='__main__':raise SystemExit(main())
