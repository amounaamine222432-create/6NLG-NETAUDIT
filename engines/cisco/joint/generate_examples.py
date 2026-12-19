#!/usr/bin/env python3
"""Build explicitly synthetic joint test bundles, oracle outside inputs."""
from pathlib import Path
import json, hashlib
ROOT=Path(__file__).resolve().parent
T='2026-12-15T10:00:00+01:00';DEV='R-JOINT-SSH';sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
def dump(p,d):p.write_text(json.dumps(d,indent=2)+'\n',encoding='utf-8')
def build():
 scenarios=[('ssh_aligned_secure',2,2,'PASS','PASS'),('ssh_aligned_insecure',1,1,'FAIL','FAIL'),('ssh_runtime_drift',2,1,'PASS','FAIL'),('ssh_missing_runtime',2,None,'PASS','UNKNOWN'),('ssh_missing_config',None,2,'UNKNOWN','PASS')]
 oracles={}
 for case,configured,observed,cis,ndts in scenarios:
  inp=ROOT/'examples'/'cases'/case/'inputs'; folder=inp/'snapshots/T00'/DEV;folder.mkdir(parents=True,exist_ok=False)
  cmds={}
  if configured is not None:cmds['show running-config']=f'version 15.4\nhostname {DEV}\nip ssh version {configured}\n!\nend\n'
  if observed is not None:cmds['show ip ssh']=f'SSH Enabled - version {observed}.0\n'
  cmds['show inventory']='PID: CISCO2911, VID: V01, SN: SYNTH-JOINT-SSH\n'
  captures=[]
  for j,(cmd,text) in enumerate(cmds.items()):
   f=folder/f'capture{j}.txt';f.write_text(text,encoding='utf-8')
   captures.append({'path':f.relative_to(inp).as_posix(),'device':DEV,'snapshot':'T00','command':cmd,'captured_at':T,'sha256':sha(f),'identity_attested':True,'complete':True,'snapshot_attested':True,'collection_context':{}})
  dump(inp/'capture_contract.json',{'schema_version':'netcapture/1','origin':'SYNTHETIC_FIXTURE','inventory_profile':'single_chassis_record_per_device','complete_device_rosters':{'T00':[DEV]},'captures':captures})
  dump(inp/'security_policy.json',{'rule_bindings':{'NDTS-8.1':[{'key':[DEV],'required':True,'allowed_versions':[2]}]}})
  dump(inp/'sha256.json',{n:sha(inp/n) for n in ('capture_contract.json','security_policy.json')})
  oracles[case]={'cis_control':'CIS-2.1.1.2','cis_expected':cis,'ndts_control':'NDTS-8.1','ndts_instance_expected':ndts,'device':DEV,'snapshot':'T00','expected_cis_targets':0 if configured is None else 1,'expected_complete_execution':configured is not None,'rationale':'Static SSH version configured in CFG and operational version in independent synthetic SHOW. Missing data must not imply compliance.'}
 dump(ROOT/'joint_oracles.json',oracles)
if __name__=='__main__':build()
