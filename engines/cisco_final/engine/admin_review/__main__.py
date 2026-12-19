import argparse,json,csv,html
from pathlib import Path
from .core import questionnaire,template,review
from audit_cli import dump,cell
p=argparse.ArgumentParser(description='6NLG — revue administrateur complémentaire');g=p.add_mutually_exclusive_group(required=True);g.add_argument('--config',type=Path);g.add_argument('--ir',type=Path);m=p.add_mutually_exclusive_group();m.add_argument('--partial',action='store_true');m.add_argument('--complete',action='store_true',help='Déclaration explicite de complétude');p.add_argument('--defaults',action='store_true');p.add_argument('--answers',type=Path);p.add_argument('--out',type=Path,required=True)
a=p.parse_args()
if not a.complete and a.defaults:p.error('Hypothèses interdites en partiel')
if a.out.exists():p.error('Choisir un nouveau répertoire')
if a.config:
 from cli import normalize
 ir=normalize(a.config.read_text(encoding='utf-8-sig'))
else:ir=json.loads(a.ir.read_text(encoding='utf-8-sig'))
q=questionnaire(ir,a.complete,a.defaults);r=review(ir,json.loads(a.answers.read_text(encoding='utf-8-sig')),a.complete,a.defaults) if a.answers else None
a.out.mkdir(parents=True,exist_ok=False);dump(a.out/'questions.json',q);dump(a.out/'answers_template.json',template(q))
if r:
 dump(a.out/'review.json',r)
 fields=list(r['controls'][0]);
 with (a.out/'comparison.csv').open('w',encoding='utf-8-sig',newline='') as f:
  w=csv.DictWriter(f,fieldnames=fields);w.writeheader();w.writerows({k:cell(v) for k,v in x.items()} for x in r['controls'])
 esc=lambda v:html.escape(str(v)); (a.out/'comparison.html').write_text('<!doctype html><meta charset="utf-8"><title>6NLG — Revue administrateur</title><h1>Revue complémentaire</h1><p>'+esc(r['before_counts'])+' → '+esc(r['after_counts'])+'</p><p>Déclarations non authentifiées.</p><table border="1"><tr>'+''.join('<th>'+esc(k)+'</th>' for k in fields)+'</tr>'+''.join('<tr>'+''.join('<td>'+esc(x[k])+'</td>' for k in fields)+'</tr>' for x in r['controls'])+'</table>',encoding='utf-8')
 print(json.dumps({k:r[k] for k in ('before_counts','after_counts','resolved','new_unknown','transitions')},ensure_ascii=False,indent=2))
else:print(f"{q['unknown']} UNKNOWN ; {len(q['questions'])} demandes (notes de revue incluses)")
