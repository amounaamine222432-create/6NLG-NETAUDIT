#!/usr/bin/env python3
"""Execute the installed NetAudit upload/worker path without Flask."""
import sys,json,collections,argparse,traceback
from pathlib import Path
HERE=Path(__file__).resolve().parent
ROOT=HERE.parent
sys.path.insert(0,str(ROOT))
from tests.test_integration_offline import run_worker
from netaudit_proxy.reports import file_for,LABELS

def main():
 p=argparse.ArgumentParser();p.add_argument('--out',default=str(ROOT/'output/benchmark_terminal_10'));a=p.parse_args();out=Path(a.out).resolve();out.mkdir(parents=True,exist_ok=True)
 summary=[];total=collections.Counter()
 for c in json.loads((HERE/'manifest.json').read_text()):
  d=out/c['id'];d.mkdir(exist_ok=True);checks=[]
  def check(name,actual,expected):checks.append(dict(check=name,actual=actual,expected=expected,ok=actual==expected))
  try:
   f=HERE/'configs'/ (c['id']+'.zip');r=run_worker(f.read_bytes(),f.name,c['vendor']);s=r['stages'];rows=r['audit']['results'];actual={x['id']:x['status'] for x in rows};total.update(actual.values())
   for phase in ('parsing','normalization','audit'):check(phase,s[phase]['status'],'DONE')
   check('preserved',s['normalization']['preserved'],True);check('directive_count',s['normalization']['directives'],s['parsing']['directives']);check('unresolved',s['parsing']['unresolved'],c['unresolved']);check('context',r['meta']['context_usable_for_static_audit'],c['complete']);check('catalog',len(actual),20 if c['vendor']=='squid' else 46)
   for k,v in c['expected'].items():check(k,actual.get(k),v)
   for name,data in [('01_parsing.json',r['parsing']),('02_ir.json',r['ir']),('03_audit.json',r['audit']),('full.json',r)]: (d/name).write_text(json.dumps(data,ensure_ascii=False,indent=2))
   for key in LABELS:
    data,name,mime=file_for(r,key);(d/name).write_bytes(data)
   entry=dict(id=c['id'],directives=s['parsing']['directives'],counts=r['audit']['counts'],checks=checks)
  except Exception as e:
   entry=dict(id=c['id'],error=str(e),checks=checks);traceback.print_exc()
  entry['ok']='error' not in entry and all(x['ok'] for x in checks);summary.append(entry);print(c['id'], 'PASS' if entry['ok'] else 'FAIL',entry.get('counts',''),flush=True)
  for x in checks:
   if not x['ok']:print('  ',x)
 report=dict(cases=len(summary),passed=sum(x['ok'] for x in summary),checks=sum(len(x['checks']) for x in summary),checks_passed=sum(y['ok'] for x in summary for y in x['checks']),verdicts=dict(total),details=summary,native_validation='NOT_RUN')
 (out/'report.json').write_text(json.dumps(report,indent=2,ensure_ascii=False));print(json.dumps({k:v for k,v in report.items() if k!='details'},indent=2));return int(report['passed']!=len(summary))
if __name__=='__main__':sys.exit(main())
