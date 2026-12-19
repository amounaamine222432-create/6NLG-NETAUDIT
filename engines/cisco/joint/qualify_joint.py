#!/usr/bin/env python3
"""Independent assertions on the joint interface, not a normative requalification."""
import argparse, collections, contextlib, json, os, pathlib, shutil, subprocess, sys, tempfile, time, traceback
import joint as j
P=pathlib.Path; ROOT=P(__file__).resolve().parent

def require(condition,msg):
 if not condition:raise AssertionError(msg)
def row(r,rid):
 a=[x for x in r['controls'] if x['id']==rid];require(len(a)==1,'unique control '+rid);return a[0]
def validate_joint(p,shared,targets):
 r=j.load(p/'joint.json');reg=j.load(p/'registry.json');evidence=j.load(p/'evidence_index.json')
 require(r['catalog_count']==len(reg)==len(r['controls'])==200,'catalog count')
 require(len({x['id'] for x in r['controls']})==200,'unique catalog')
 require({x['id'] for x in reg}=={x['id'] for x in r['controls']},'catalog identity')
 require(sum(x['engine']=='CIS90' and not x['manual'] for x in r['controls'])==87,'CIS automated count')
 require(sum(x['engine']=='NDTS110' for x in r['controls'])==110,'NDTS count')
 require(r['counts']==dict(collections.Counter(x['verdict'] for x in r['controls'])),'recount')
 require(r['counts'].get('MANUAL')==3 and all(not x['details'] for x in r['controls'] if x['manual']),'manual exclusion')
 require(r['shared_capture_execution'] is shared and r['cis_targets_executed']==targets,'shared execution status')
 require(r['capture_count']==len(evidence),'capture index count')
 for x in r['cis_execution_index']:
  if not shared:continue
  src=evidence[x['source_id']];require(src['sha256']==x['sha256'] and [src['snapshot'],src['device']]==x['target'] and src['command']=='show running-config','shared source binding')
  native=j.load(p/x['native_report']);idx={n['cis_id']:n for n in native['controls']}
  for k,n in idx.items():
   d=[q for q in row(r,'CIS-'+k)['details'] if [q['snapshot'],q['device']]==x['target']]
   require(len(d)==1 and d[0]['source_id']==x['source_id'] and d[0]['input_sha256']==x['sha256'] and d[0]['verdict']==n['status'] and d[0]['conditional_verdict']==n['conditional_status'],'native CIS parity')
 # Check all non-temporal NDTS scoped statuses and instance details against the native engine.
 native=j.load(p/'ndts/audit.json')
 for g in native['networks']:
  for n in g['rules']:
   if n['rule_id'].startswith('NDTS-10.'):continue
   d=[q for q in row(r,n['rule_id'])['details'] if (q['scope'],q['snapshot'])==(g['scope'],g['snapshot'])]
   require(len(d)==1 and d[0]['verdict']==n['verdict'],'native NDTS parity')
   expected=[(q['key'],q['verdict'],q.get('refs',[])) for q in n['instances']]
   require([(q['key'],q['verdict'],q['refs']) for q in d[0]['instances']]==expected,'native NDTS instance parity')
 for x in r['controls']:
  if x['engine']=='NDTS110':require(set(j.source_refs(x['details']))<=set(evidence),'NDTS source linkage')
 require((p/'joint.html').is_file() and (p/'joint.csv').is_file(),'output formats')
 return r

def ssh_case(p,oracle,local):
 has_cfg=oracle['expected_complete_execution'];r=validate_joint(p,not local and has_cfg,1 if has_cfg else 0)
 ni=row(r,oracle['ndts_control']);instances=[i for d in ni['details'] for i in d['instances'] if i['key']==[oracle['device']]]
 require(len(instances)==1 and instances[0]['verdict']==oracle['ndts_instance_expected'],'NDTS operational oracle')
 if instances[0]['verdict'] in ('PASS','FAIL'):require(bool(instances[0]['refs']),'operational proof required')
 ci=row(r,oracle['cis_control']);
 if not has_cfg:
  require(r['execution_status']=='JOINT_INCOMPLETE' and r['failures'] and not ci['details'] and ci['verdict']=='UNKNOWN','missing CFG cannot pass')
 elif not local:
  require(r['execution_status']=='JOINT_SYNTHETIC_EXECUTION_PASS','joint execution status')
  require(len(ci['details'])==1 and ci['details'][0]['verdict']==oracle['cis_expected'],'CIS configured SSH oracle')
  require(ci['verdict']==oracle['cis_expected'],'CIS scoped aggregation')
 return {'status':'PASS','ndts_expected':oracle['ndts_instance_expected'],'ndts_obtained':instances[0]['verdict'],'cis_expected':oracle['cis_expected'],'cis_obtained':ci['verdict'] if not local or not has_cfg else None,'same_capture':r['shared_capture_execution'],'cis_raw_tested':not local and has_cfg,'missing_cfg_tested':not has_cfg}

def local_ir_ssh(out,runtime):
 # Real CIS90 engine; independently authored canonical IR, not an equivalent CFG parse.
 results=[]
 with tempfile.TemporaryDirectory(prefix='cis-ir-probe-') as tmp:
  _,_,_,engine=runtime
  for ver,expected in [(2,'PASS'),(1,'FAIL'),(None,'UNKNOWN')]:
   target=out/('cis_ir_'+str(ver));src=P(tmp)/('probe_'+str(ver)+'.json')
   code="from tests_cisco_defaults.test_integration_contract import canonical; import sys,json; x=canonical(); x['device']['software_version']='15.4'; v=json.loads(sys.argv[1]); x['system']['management']['ssh'].update(version=v, version_setting='configured' if v is not None else None); print(json.dumps(x))"
   raw=subprocess.check_output([sys.executable,'-c',code,json.dumps(ver)],cwd=engine);src.write_bytes(raw)
   j.run([sys.executable,str(engine/'audit_cli.py'),'--ir',str(src),'--mode','partial','--out',str(target)],engine,os.environ,out/('cis_ir_'+str(ver)+'.log'))
   r=j.load(target/'partial.json');j.validate_cis(r);v=next(x['status'] for x in r['controls'] if x['cis_id']=='2.1.1.2');require(v==expected,'CIS IR oracle')
   results.append({'version':ver,'expected':expected,'actual':v,'status':'PASS','scope':'SYNTHETIC_IR_ONLY'})
 return results

def main():
 a=argparse.ArgumentParser();a.add_argument('--out',type=P,required=True);a.add_argument('--cis-python',default=os.environ.get('NETAUDIT_CIS_PYTHON',sys.executable));a.add_argument('--local',action='store_true');x=a.parse_args();out=x.out.resolve();out.mkdir(parents=True,exist_ok=False);os.chmod(out,0o700);start=time.monotonic();rows=[]
 j.verify_distribution();temp_runtime=tempfile.TemporaryDirectory(prefix='p6c-qual-runtime-');runtime=j.prep(P(temp_runtime.name));oracles=j.load(ROOT/'joint_oracles.json');oracle_sha=j.sha(ROOT/'joint_oracles.json')
 def invoke(name,extra,expect_rc=0,smoke=False):
  with tempfile.TemporaryDirectory(prefix='p6c-qual-case-') as d, (out/(name+'.log')).open('w') as f, contextlib.redirect_stdout(f):
   aa=argparse.Namespace(out=out/name,cis_python=x.cis_python,root=P(extra[1]) if extra else None,case=extra[3] if extra else None,as_of=extra[5] if extra else None,local_ir_smoke=smoke)
   rc=j.audit(aa,runtime,P(d))
  require(rc==expect_rc,f'{name}: exit {rc} expected {expect_rc}')
  return out/name
 def record(name,fn):
  try:rr=fn();rows.append({'case':name,**rr})
  except Exception as e:rows.append({'case':name,'status':'FAIL','error':type(e).__name__+': '+str(e)})
  print(rows[-1],flush=True);j.dump(out/'results.json',rows)
 def temporal():
  p=invoke('temporal',[],smoke=x.local);r=validate_joint(p,not x.local,1 if x.local else 4)
  n=j.load(p/'ndts/temporal_audit.json');expected={'NDTS-10.1':'FAIL','NDTS-10.2':'PASS','NDTS-10.3':'FAIL','NDTS-10.4':'PASS','NDTS-10.5':'UNKNOWN','NDTS-10.6':'PASS','NDTS-10.7':'FAIL','NDTS-10.8':'PASS','NDTS-10.9':'PASS','NDTS-10.10':'PASS'}
  require(len(n['instances'])==10 and {i['rule_id']:i['verdict'] for i in n['instances']}==expected,'temporal oracle')
  for rid,v in expected.items():require(row(r,rid)['verdict']==('FAIL' if v=='FAIL' else 'UNKNOWN'),'conservative temporal rollup')
  require(r['capture_count']==30,'temporal bundle source count');return {'status':'PASS','temporal_instances':10,'same_capture':r['shared_capture_execution'],'cis_targets':r['cis_targets_executed']}
 record('temporal',temporal)
 for case,o in oracles.items():
  def run_case(case=case,o=o):
   p=invoke(case,['--root',str(ROOT/'examples'),'--case',case,'--as-of','2026-12-15T10:05:00+01:00'],expect_rc=0 if o['expected_complete_execution'] else 2,smoke=x.local and o['expected_complete_execution']);return ssh_case(p,o,x.local)
  record(case,run_case)
 def tamper():
  with tempfile.TemporaryDirectory(prefix='joint-tamper-') as d:
   root=P(d)/'bundle';shutil.copytree(ROOT/'examples',root);inp=root/'cases/ssh_aligned_secure/inputs';f=inp/j.load(inp/'capture_contract.json')['captures'][0]['path'];f.write_bytes(f.read_bytes()+b'\n! tampered\n');p=out/'tampered'
   with tempfile.TemporaryDirectory(prefix='p6c-bad-case-') as d2, (out/'tampered.log').open('w') as log, contextlib.redirect_stdout(log):
    try:rc=j.audit(argparse.Namespace(root=root,case='ssh_aligned_secure',as_of='2026-12-15T10:05:00+01:00',out=p,cis_python=x.cis_python,local_ir_smoke=False),runtime,P(d2))
    except Exception:traceback.print_exc(file=log);rc=2
   require(rc!=0 and not (p/'joint.json').exists(),'tampered input accepted')
   require('capture digest mismatch' in (p/'ndts.log').read_text(),'wrong rejection reason');return {'status':'PASS','rejected':True,'reason':'capture digest mismatch'}
 record('tampered_input',tamper)
 if x.local:record('cis_ir_ssh_probes',lambda:{'status':'PASS','cases':local_ir_ssh(out,runtime)})
 temp_runtime.cleanup();require(oracle_sha==j.sha(ROOT/'joint_oracles.json'),'oracle changed')
 ok=all(r['status']=='PASS' for r in rows);r={'status':('P6C_LOCAL_COMPONENT_SMOKE_PASS' if x.local else 'P6C_JOINT_TARGETED_PASS') if ok else 'P6C_JOINT_FINDINGS','local_only':x.local,'tests':len(rows),'matches':sum(r['status']=='PASS' for r in rows),'same_capture_cases':sum(r.get('same_capture') is True for r in rows),'oracle_sha256':oracle_sha,'duration_seconds':round(time.monotonic()-start,3),'results':rows,'limitations':['Local mode uses CIS on separate synthetic IR, not shared raw input.','WSL joint mode uses official TTP and exact same manifest-bound CFG bytes.','Targeted synthetic tests, not blind independent qualification of all 200 controls.']};j.dump(out/'summary.json',r);print(json.dumps(r,indent=2));return 0 if ok else 2
if __name__=='__main__':sys.exit(main())
