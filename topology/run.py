import argparse,collections,datetime,hashlib,json,os,pathlib,subprocess,sys,tempfile,csv
from adapter import adapt
P=pathlib.Path; ROOT=P(__file__).resolve().parent
p=argparse.ArgumentParser();p.add_argument('--engine',type=P,required=True);p.add_argument('--out',type=P,required=True);p.add_argument('--reference-ir',action='store_true');a=p.parse_args();engine=a.engine.resolve();out=a.out.resolve();out.mkdir(parents=True,exist_ok=True)
def load(p):return json.loads(P(p).read_text())
def dump(p,o):P(p).write_text(json.dumps(o,ensure_ascii=False,indent=2)+'\n')
def sha(p):return hashlib.sha256(P(p).read_bytes()).hexdigest()
devices=['R1','R2','R3'];ref={};checks=[]
def check(n,v):
 if not v:raise AssertionError(n)
 checks.append(n)
# Re-run CIS audit even in local reference mode, compare unchanged verdict document.
cis=engine/'cisco_final/engine'
for d in devices:
 src=ROOT/'inputs'/f'{d}.cfg';r=ROOT/'reference'/d;target=out/d;target.mkdir()
 parsing=load(r/'parsing.json');ir=load(r/'02_normalisation_ir.json')
 if not a.reference_ir:
  subprocess.run([sys.executable,str(ROOT/'extract_cis.py'),str(src),str(target)],cwd=cis,env={**os.environ,'PYTHONPATH':str(cis)},check=True)
  check(d+' TTP et IR identiques à WSL précédent',load(target/'parsing.json')==parsing and load(target/'ir.json')==ir)
 else:dump(target/'parsing.json',parsing);dump(target/'ir.json',ir)
 ref[d]=(sha(src),parsing,ir)
 subprocess.run([sys.executable,str(cis/'audit_cli.py'),'--ir',str(target/'ir.json'),'--mode','complete','--declare-complete','--assume-ios15-defaults','--lab-profile',str(r/'lab_profile.json'),'--out',str(target/'native')],cwd=cis,check=True)
 check(d+' audit CIS strict et conditionnel inchangés',load(target/'native/complete.json')==load(r/'cis_audit.json'))
sys.path.insert(0,str(engine/'cisco/joint'));import joint
check('Distribution NDTS intègre',joint.verify_distribution()>0)
with tempfile.TemporaryDirectory() as t:
 n,c,nd,ce=joint.prep(P(t))
 env={**os.environ,'PYTHONDONTWRITEBYTECODE':'1','PYTHONPATH':os.pathsep.join([str(nd),str(ROOT)]+[str(n/'dependencies'/x) for x in ('P2_FINAL','P3_FINAL','P4_FINAL')])}
 subprocess.run([sys.executable,str(ROOT/'ndts_runner.py'),str(ROOT),str(out)],cwd=nd,env=env,check=True)
baseline=load(out/'before/audit.json');after=load(out/'after/audit.json')
def rows(x):return {(r['rule_id'],json.dumps(i['key'],sort_keys=True)):i for r in x['networks'][0]['rules'] for i in r['instances']}
b=rows(baseline);f=rows(after)
check('Verdicts et motifs NDTS identiques au dernier WSL',[(k,v['verdict'],v.get('reason')) for k,v in b.items()]==[(k,v['verdict'],v.get('reason')) for k,v in rows(load(ROOT/'reference/baseline_audit.json')).items()])
check('Même périmètre instances',set(b)==set(f))
check('Verdicts connus inchangés',all(f[k]['verdict']==v['verdict'] for k,v in b.items() if v['verdict']!='UNKNOWN'))
trace=load(out/'trace.json');check('3 configurations entièrement reconnues',all(x['after']==0 and x['before']==69 for x in trace))
check('Trois anomalies préservées',sum(x['verdict']=='FAIL' for x in f.values())==3)
def counts(d):return dict(collections.Counter(i['verdict'] for i in d.values()))
def globalc(x):return dict(collections.Counter(i['verdict'] for i in x['networks'][0]['rules']))
summary={'execution':'REFERENCE_IR_REPLAY' if a.reference_ir else 'FULL_REPARSE_WSL','cis_unchanged':True,'ndts_before':counts(b),'ndts_after':counts(f),'global_before':globalc(baseline),'global_after':globalc(after),'transitions':dict(collections.Counter(b[k]['verdict']+' -> '+f[k]['verdict'] for k in b)),'trace_summary':[{k:v for k,v in x.items() if k!='lines'} for x in trace],'checks':checks,'negative_tests':load(out/'negative_tests.json')}
dump(out/'summary.json',summary)
with (out/'comparatif.csv').open('w',newline='') as fp:
 w=csv.writer(fp);w.writerow(['rule','instance','before','after','reason'])
 for k in sorted(b):w.writerow([*k,b[k]['verdict'],f[k]['verdict'],f[k].get('reason')])
print(json.dumps(summary,ensure_ascii=False))
