"""Single CLI entry point for the validated conditional/static CIS90 engine."""
import argparse, csv, hashlib, html, json, tempfile, shutil, os
from pathlib import Path
from cisco_defaults.verdicts_final import run
from cisco_defaults.integration_contract import prepare_snapshot, VERDICTS, MANUAL
from cisco_defaults.registry import Registry

VERSION='1.0.0'
LIMITS=['Synthetic lab results, when enabled, are conditional only and are not independent compliance evidence.', 'Conditional results are not independently verified compliance.', 'Completeness and IOS defaults are assumptions unless separately evidenced.', '13 discrepancies remain on the 337 targeted comparisons; 44 historical scenarios were unavailable.', 'CIS benchmark v4.1.1 is archived; vendor scope approval remains incomplete.']
FIELDS=['cis_id','title','status','conditional_status','conditional_only','reason','conditional_reason','conditional_source','assumptions','evidence_origin','applicability','ir_paths']
def load(p): return json.loads(p.read_text(encoding='utf-8-sig')) if p else None
def sha(data): return hashlib.sha256(data).hexdigest()
def dump(path,obj): path.write_text(json.dumps(obj,ensure_ascii=False,indent=2,allow_nan=False)+'\n',encoding='utf-8')
def cell(v):
    s=json.dumps(v,ensure_ascii=False) if isinstance(v,(list,dict,bool)) else '' if v is None else str(v)
    return "'"+s if s.lstrip().startswith(('=','+','-','@','\t','\r')) else s

def check(report):
    rows=report['controls']; ids=set(Registry().ids())
    if len(rows)!=87 or {r['cis_id'] for r in rows}!=ids or set(report['manual_controls'])!=MANUAL: raise ValueError('Control coverage mismatch')
    for r in rows:
        if r['status'] not in VERDICTS or r['conditional_status'] not in VERDICTS: raise ValueError('Invalid verdict')
        if r['conditional_status']!=r['status'] and (not r['conditional_only'] or not r['assumptions'] or not r['conditional_source']): raise ValueError('Unlabelled conditional decision')
        if report['partial_config'] and r['conditional_only']: raise ValueError('Conditional decision in partial audit')
    for field,key in [('status','counts'),('conditional_status','conditional_counts')]:
        if {v:sum(r[field]==v for r in rows) for v in VERDICTS}!=report[key]: raise ValueError('Count mismatch')

def render(report):
    esc=lambda x:html.escape(str(x),quote=True)
    rows=[]
    for r in report['controls']:
        rows.append('<tr>'+''.join('<td>'+esc(cell(r.get(k)))+'</td>' for k in FIELDS)+'</tr>')
    summaries=''.join('<section><h2>'+esc(label)+'</h2><p>'+esc(', '.join(f'{v}: {report[key][v]}' for v in sorted(VERDICTS)))+'</p></section>' for label,key in [('Strict','counts'),('Conditionnel','conditional_counts')])
    return '<!doctype html><html lang="fr"><meta charset="utf-8"><title>6NLG CIS90 — Audit</title><style>body{font:15px system-ui;margin:2rem;color:#182b3b}h1{color:#163c60}section{background:#edf3f7;padding:1rem;margin:1rem 0}table{border-collapse:collapse;width:100%;font-size:13px}td,th{padding:.6rem;border:1px solid #d4dde5;vertical-align:top;overflow-wrap:anywhere}th{background:#163c60;color:white}tr:nth-child(even){background:#f3f6f8}</style><h1>6NLG — CIS90</h1><p>Mode : '+esc('partiel' if report['partial_config'] else 'complet')+' | Complétude déclarée : '+esc(report['completeness_declared'])+' | Défauts supposés : '+esc(report['ios15_defaults_assumed'])+'</p><p>Empreinte IR : '+esc(report['snapshot_sha256'])+'</p>'+summaries+'<p>Contrôles manuels (non évalués) : '+esc(', '.join(report['manual_controls']))+'</p><h2>Réserves</h2><ul>'+''.join('<li>'+esc(x)+'</li>' for x in LIMITS)+'</ul><h2>Contrôles</h2><table><thead><tr>'+''.join('<th>'+esc(k)+'</th>' for k in FIELDS)+'</tr></thead><tbody>'+''.join(rows)+'</tbody></table></html>'

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__); p.add_argument('--version',action='version',version=VERSION)
    g=p.add_mutually_exclusive_group(required=True);g.add_argument('--config',type=Path);g.add_argument('--ir',type=Path)
    p.add_argument('--mode',choices=['partial','complete','both'],default='partial');p.add_argument('--out',type=Path,required=True)
    p.add_argument('--declare-complete',action='store_true');p.add_argument('--assume-ios15-defaults',action='store_true')
    for n in ('attestation','defaults','operational'):p.add_argument('--'+n,type=Path)
    p.add_argument("--lab-profile",type=Path)
    a=p.parse_args(argv)
    if a.lab_profile and (a.mode=="partial" or not a.declare_complete or any(getattr(a,n) for n in ("attestation","defaults","operational"))):p.error("Lab mode requires complete/both, --declare-complete and isolated synthetic evidence")
    if a.mode=='partial' and (a.declare_complete or a.assume_ios15_defaults):p.error('Complete assumptions require complete/both mode')
    if a.assume_ios15_defaults and not a.declare_complete:p.error('Defaults hypothesis requires completeness declaration')
    if a.out.exists():p.error('Output already exists; choose a new directory')
    source=a.config or a.ir; raw=source.read_bytes()
    if a.config:
        from cli import normalize
        ir=normalize(raw.decode('utf-8-sig'))
    else:ir=json.loads(raw.decode('utf-8-sig'))
    doc=prepare_snapshot(ir); evidence={n:load(getattr(a,n)) for n in ('attestation','defaults','operational')}
    results={}
    for m in ('partial','complete'):
        if a.mode not in (m,'both'):continue
        r=run(doc,partial_config=m=='partial',declare_complete=m=='complete' and a.declare_complete,assume_ios15_defaults=m=='complete' and a.assume_ios15_defaults,lab_profile=load(a.lab_profile) if m=="complete" else None,**evidence);check(r);results[m]=r
    a.out.parent.mkdir(parents=True,exist_ok=True)
    tmp=Path(tempfile.mkdtemp(prefix='.audit-',dir=a.out.parent))
    try:
        for m,r in results.items():
            dump(tmp/(m+'.json'),r)
            with (tmp/(m+'.csv')).open('w',encoding='utf-8-sig',newline='') as f:
                w=csv.DictWriter(f,fieldnames=FIELDS);w.writeheader();w.writerows({k:cell(row.get(k)) for k in FIELDS} for row in r['controls'])
            (tmp/(m+'.html')).write_text(render(r),encoding='utf-8')
        dump(tmp/'manifest.json',{'release':VERSION,'input_kind':'cfg' if a.config else 'ir','input_sha256':sha(raw),'reports':{m:{'strict':r['counts'],'conditional':r['conditional_counts'],'conditional_changes':r['conditional_changes']} for m,r in results.items()},'files':{x.name:sha(x.read_bytes()) for x in sorted(tmp.iterdir())},'lab_profile_sha256':sha(a.lab_profile.read_bytes()) if a.lab_profile else None,'limitations':LIMITS})
        if a.out.exists():raise FileExistsError(a.out)
        tmp.rename(a.out)
    finally:
        if tmp.exists():shutil.rmtree(tmp)
    print(json.dumps({m:{'strict':r['counts'],'conditional':r['conditional_counts']} for m,r in results.items()},ensure_ascii=False,indent=2));return 0
if __name__=='__main__':raise SystemExit(main())
