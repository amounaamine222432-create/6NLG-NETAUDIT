#!/usr/bin/env python3
"""Select a local Python only after the real official template pipeline works."""
import argparse, json, os, pathlib, subprocess, sys
import joint as j
P=pathlib.Path

def main():
 p=argparse.ArgumentParser();p.add_argument('--engine',type=P,required=True);p.add_argument('--out',type=P,required=True);a=p.parse_args();root=P(os.environ.get('NETAUDIT_CIS_ROOT',P.home()/'projet-6nlg/6NLG_V2_INTEGRATION_FINALE/6NLG_ROUTEURS_FINAL_COMPLET'));base=P.home()/'projet-6nlg';old=base/'6NLG_V2_INTEGRATION_FINALE';explicit=os.environ.get('NETAUDIT_CIS_PYTHON');candidates=[]
 if explicit:candidates=[P(explicit)]
 else:
  candidates=[old/'6nlg_cis90_final_independant/.venv/bin/python',old/'6nlg_fusion_binome/.venv/bin/python',base/'6NLG_NETAUDIT_FINAL/.venv/bin/python',base/'network-config-audit/.venv/bin/python',base/'network-config-audit/.venv-interface/bin/python',root/'.venv/bin/python',root/'.venv_cis90/bin/python']
  if os.environ.get('VIRTUAL_ENV'):candidates.append(P(os.environ['VIRTUAL_ENV'])/'bin/python')
  candidates.append(P(sys.executable))
 code='''import json,sys,importlib.metadata as m
assert sys.version_info >= (3,10)
from ttp_templates.utils.cisco_ios_process_show_running_config_vrf import transform_vrfs_config
from cli import normalize
cfg="version 15.4\\nhostname P6C-PROBE\\nip vrf DEMO\\n rd 65000:1\\n!\\ninterface GigabitEthernet0/0\\n ip vrf forwarding DEMO\\n ip address 192.0.2.1 255.255.255.0\\n!\\nip ssh version 2\\nend\\n"
ir=normalize(cfg)
assert isinstance(ir,dict) and ir
print(json.dumps({'python':sys.version.split()[0],'ttp':m.version('ttp'),'ttp-templates':m.version('ttp-templates'),'pydantic':m.version('pydantic')}))'''
 tried=[];chosen=None;seen=set()
 for py in candidates:
  if str(py) in seen:continue
  seen.add(str(py))
  if not py.is_file() or not os.access(py,os.X_OK):continue
  try:
   r=subprocess.run([str(py),'-c',code],cwd=a.engine,env={**os.environ,'PYTHONDONTWRITEBYTECODE':'1'},capture_output=True,text=True,timeout=90)
   entry={'python_path':str(py),'returncode':r.returncode,'status':'PASS' if r.returncode==0 else 'FAIL'}
   if r.returncode==0:
    entry['versions']=json.loads(r.stdout.strip().splitlines()[-1]);chosen=str(py);tried.append(entry);break
   entry['diagnostic']=r.stderr.splitlines()[-1][:400] if r.stderr.splitlines() else 'preflight failed';tried.append(entry)
  except Exception as e:tried.append({'python_path':str(py),'status':'FAIL','diagnostic':type(e).__name__})
 j.dump(a.out,{'status':'CIS_RAW_PREFLIGHT_PASS' if chosen else 'CIS_RAW_PREFLIGHT_FAILED','selected':chosen,'candidates':tried})
 if chosen:print(chosen);return 0
 return 2
if __name__=='__main__':sys.exit(main())
