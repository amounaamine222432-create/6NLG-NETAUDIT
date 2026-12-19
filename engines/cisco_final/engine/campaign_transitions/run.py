"""Execute real TTP/IR/CIS tests; no defaults. Run from project root with PYTHONPATH=."""
import json, sys
from pathlib import Path
from cli import normalize
from admin_review.core import baseline
from config_merger.engine import merge
from collections import Counter
P=Path(__file__).resolve().parent
initial=(P/'initial.cfg').read_text()
before=baseline(normalize(initial),False,False)
b={r['cis_id']:r['conditional_status'] for r in before['controls']}
results={}; errors=[]
for name, spec in json.loads((P/'oracles.json').read_text()).items():
 result=merge(initial,[(P/(name+'.cfg')).read_text()]); cfg=result['merged']; status='BLOCKED' if cfg is None else 'MERGED'
 row={'status':status,'conflicts':len(result['conflicts']),'expected':spec['expected'],'complete':spec['complete']}
 if status!=spec['status']: errors.append(name+': status')
 if cfg is not None:
  after=baseline(normalize(cfg),spec['complete'],False); a={r['cis_id']:r['conditional_status'] for r in after['controls']}
  row.update(counts=after['conditional_counts'],transitions=dict(Counter(b[k]+' -> '+a[k] for k in b)),actual={k:a[k] for k in spec['expected']})
  for k,v in spec['expected'].items():
   if b[k]!='UNKNOWN' or a[k]!=v:errors.append(f'{name} {k}: {b[k]} -> {a[k]}, attendu UNKNOWN -> {v}')
 results[name]=row; print(name,json.dumps(row,ensure_ascii=False))
report={'initial':before['conditional_counts'],'results':results,'errors':errors,'defaults':False}
(P/'results.json').write_text(json.dumps(report,indent=2,ensure_ascii=False)+'\n');print('ECHECS:',len(errors));sys.exit(bool(errors))
