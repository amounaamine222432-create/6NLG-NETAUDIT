import argparse, pathlib as P, sys, tempfile, json, traceback, hashlib, collections, contextlib
A=argparse.ArgumentParser();A.add_argument('--joint',type=P.Path,required=True);A.add_argument('--out',type=P.Path,required=True);A.add_argument('--cis-python',default=sys.executable);A.add_argument('--ndts-only',action='store_true');a=A.parse_args();base=P.Path(__file__).resolve().parent;sys.path.insert(0,str(a.joint.resolve()));import joint as j;from qualify_joint import validate_joint,row
out=a.out.resolve();out.mkdir(parents=True,exist_ok=False);oraclefile=base/'oracles.json';oracles=j.load(oraclefile);results=[];j.verify_distribution()
with tempfile.TemporaryDirectory() as tmp:
 runtime=j.prep(P.Path(tmp));
 for case,o in oracles.items():
  dest=out/case
  try:
   inp=base/'bundles/cases'/case/'inputs';m=j.load(inp/'capture_contract.json');cfg=next(x for x in m['captures'] if x['command']=='show running-config');assert j.sha(inp/cfg['path'])==o['cfg_sha256']
   with tempfile.TemporaryDirectory() as work, (out/(case+'.log')).open('w') as log,contextlib.redirect_stdout(log):
    rc=j.audit(argparse.Namespace(out=dest,cis_python=a.cis_python,root=base/'bundles',case=case,as_of='2026-12-15T10:05:00+01:00',local_ir_smoke=a.ndts_only),runtime,P.Path(work))
   assert rc==0
   r=validate_joint(dest,not a.ndts_only,1);checks=[]
   for rid,expected in {'NDTS-8.1':o['ndts'],**o['additional']}.items():
    key=[o['device']]+(['GigabitEthernet0/0'] if rid=='NDTS-2.5' else ['GigabitEthernet0/1'] if rid=='NDTS-2.7' else [])
    ins=[i for d in row(r,rid)['details'] for i in d['instances'] if i['key']==key];actual=ins[0]['verdict'] if len(ins)==1 else 'MISSING_OR_AMBIGUOUS';checks.append(dict(rule=rid,expected=expected,actual=actual,match=actual==expected))
   if not a.ndts_only:
    actual=row(r,'CIS-2.1.1.2')['verdict'];checks.append(dict(rule='CIS-2.1.1.2',expected=o['cis'],actual=actual,match=actual==o['cis']))
    assert r['cis_execution_index'][0]['sha256']==o['cfg_sha256']
   result=dict(case=case,status='PASS' if all(c['match'] for c in checks) else 'FAIL',checks=checks,counts=r['counts'],capture_count=r['capture_count'])
  except Exception as e:
   result=dict(case=case,status='FAIL',error=type(e).__name__+': '+str(e));(out/(case+'.error.log')).write_text(traceback.format_exc())
  results.append(result);print(json.dumps(result),flush=True)
summary=dict(status=('NDTS_LOCAL_ONLY_PASS' if a.ndts_only else 'CLI_JOINT_TARGETED_PASS') if all(x['status']=='PASS' for x in results) else 'CLI_FINDINGS',local_only=a.ndts_only,results=results,oracle_sha256=j.sha(oraclefile));j.dump(out/'summary.json',summary);sys.exit(0 if all(x['status']=='PASS' for x in results) else 2)
