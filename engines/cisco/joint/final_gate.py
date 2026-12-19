#!/usr/bin/env python3
"""Validate new execution results from both upstream launchers and joint cases."""
import argparse,collections,hashlib,json,pathlib,re,tarfile,zipfile,io,sys
import joint as j
P=pathlib.Path;ROOT=P(__file__).resolve().parent

def read_archive(path):
 with tarfile.open(path,'r:gz') as t:
  files={}
  for m in t.getmembers():
   n=m.name.removeprefix('./')
   if m.isdir():continue
   if not m.isfile() or n in files or P(n).is_absolute() or '..' in P(n).parts:raise ValueError('unsafe or duplicate result entry')
   files[n]=t.extractfile(m).read()
  return files

def gate(run):
 checks={};errors={}
 def check(name,fn):
  try:checks[name]=bool(fn())
  except Exception as e:checks[name]=False;errors[name]=type(e).__name__+': '+str(e)
 def rc(n):return (run/(n+'.rc')).read_text().strip()=='0'
 def jsonfile(n):return j.load(run/n)
 def archive(prefix):
  a=list((run/'regressions').glob(prefix+'*.tar.gz'))
  if len(a)!=1:raise ValueError('expected exactly one archive '+prefix)
  return read_archive(a[0])
 check('preflight',lambda:rc('preflight') and jsonfile('preflight.json')['status']=='CIS_RAW_PREFLIGHT_PASS')
 check('unit_tests',lambda:rc('unit_tests') and re.search(r'Ran 31 tests in ',(run/'unit_tests.log').read_text()) and re.search(r'^OK\s*$',(run/'unit_tests.log').read_text(),re.M))
 def joint():
  q=jsonfile('qualification/summary.json');rr=q['results'];return rc('joint') and q['status']=='P6C_JOINT_TARGETED_PASS' and q['local_only'] is False and q['matches']==q['tests']==len(rr)==7 and q['same_capture_cases']==5 and all(r['status']=='PASS' for r in rr) and q['oracle_sha256']==j.sha(ROOT/'joint_oracles.json')
 check('joint_synthetic',joint)
 def ndts():
  f=archive('NETAUDIT_P6_A_PLUS_COMPLETE_RESULTATS_');get=lambda n:json.loads(f[n]);q=get('qualification/summary.json');g=get('final_gate.json');rows=get('qualification/results.json');o=get('qualification/oracles.json')
  with zipfile.ZipFile(ROOT/'engines/ndts_qualification.zip') as z:digest=hashlib.sha256(z.read('p5_corrected.zip')).hexdigest()
  return rc('ndts_regression') and g['status']=='P6A_PLUS_330_SYNTHETIC_PASS' and all(g['checks'].values()) and q['candidate_sha256']==digest and q['matches']==q['total']==len(rows)==len(o)==330 and q['triplet_rules']==110 and len({r['case'] for r in rows})==330 and hashlib.sha256(f['qualification/oracles.json']).hexdigest()==q['oracle_sha256'] and all(r['status']=='PASS' and r['actual']==o[r['case']]['expected'] and r['rule_id']==o[r['case']]['rule_id'] and r['refs_ok'] for r in rows)
 check('ndts_regression',ndts)
 def cis():
  f=archive('NETAUDIT_P6_B_CIS90_FIX_RESULTATS_');get=lambda n:json.loads(f[n]);q=get('replay/summary.json');v=get('export_verification.json');rows=get('replay/comparisons_337.json')
  if isinstance(rows,dict):rows=rows.get('rows',rows.get('comparisons',[]))
  for line in f['RESULTS_SHA256SUMS'].decode().splitlines():
   digest,name=line.split(None,1);name=name.lstrip(' *').removeprefix('./');
   if hashlib.sha256(f[name]).hexdigest()!=digest:return False
  with zipfile.ZipFile(ROOT/'engines/cis_qualification.zip') as z:ref=json.loads(z.read('reference/p2_wsl_individual_reference.json'))['rows']
  baseline={(x['case_id'],x['cis_id']):(x['strict'],x['conditional']) for x in ref}
  return rc('cis_regression') and q['status']=='P6B_CIS90_REPLAY_PASS' and q['qualified'] and q['engine']=='installed' and q['source_integrity'] and q['input_integrity'] and q['executed']==74 and q['pair_matches_p2_wsl']==q['comparisons']==len(rows)==337 and q['strict_matches_oracle']==214 and q['conditional_matches_oracle']==324 and q['conditional_oracle_disagreements']==13 and v['status']=='P6B_EXPORTED_RESULTS_CONSISTENT' and {(r['case_id'],r['cis_id']):(r['strict'],r['conditional']) for r in rows}==baseline
 check('cis_regression',cis)
 result={'status':'P6C_JOINT_QUALIFICATION_PASS' if all(checks.values()) else 'P6C_INCOMPLETE_OR_FINDINGS','checks':checks,'errors':errors,'qualification':'Targeted joint synthetic execution + separate historical replays. Not universal CIS/NDTS compliance, not live IOS, not blind independent qualification.','catalog_controls':200,'automated_controls':197,'manual_controls':3}
 j.dump(run/'final_gate.json',result);print(json.dumps(result,indent=2));return 0 if all(checks.values()) else 2
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('run',type=P);a=p.parse_args();sys.exit(gate(a.run))
