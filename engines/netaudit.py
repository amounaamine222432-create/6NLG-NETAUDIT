#!/usr/bin/env python3
"""MV08 orchestration only. Native verdicts and evidence retained."""
import argparse, collections, csv, hashlib, html, json, os, pathlib, re, subprocess, sys
P=pathlib.Path; ROOT=P(__file__).resolve().parent

def detect(text):
    patterns={'juniper':r'^set (?:system|version|interfaces|protocols|routing-options|security)\b','fortinet':r'^config (?:system|firewall|router|vpn|vdom)\b','cisco':r'^(?:hostname\s+\S+|version\s+\d|interface\s+\S+|ip routing\s*$)'}
    found=[v for v,p in patterns.items() if re.search(p,text,re.M)]
    if len(found)!=1: raise ValueError('Format ambigu ou non reconnu: '+str(found))
    return found[0]
def dump(p,o): p.write_text(json.dumps(o,ensure_ascii=False,indent=2,allow_nan=False)+'\n',encoding='utf-8')
def load(p): return json.loads(p.read_text(encoding='utf-8-sig'))
def render(out,vendor,mode,rows,meta):
    ids=[r['id'] for r in rows]
    if len(ids)!=len(set(ids)): raise ValueError('duplicate control')
    if any(r['verdict'] not in ('PASS','FAIL','NA','UNKNOWN','MANUAL','NOT_APPLICABLE','NO_INSTANCE') for r in rows): raise ValueError('unexpected verdict')
    report=dict(schema='netaudit-mv08/1',vendor=vendor,mode=mode,counts=dict(collections.Counter(r['verdict'] for r in rows)),controls=rows,**meta)
    dump(out/'audit.json',report)
    with (out/'audit.csv').open('w',encoding='utf-8-sig',newline='') as f:
        w=csv.writer(f);w.writerow(['id','title','verdict','native_verdict']);w.writerows([[r['id'],r.get('title',''),r['verdict'],r['native_verdict']] for r in rows])
    esc=lambda s:html.escape(str(s))
    (out/'audit.html').write_text('<!doctype html><meta charset="utf-8"><title>NETAUDIT</title><h1>NETAUDIT — '+esc(vendor)+'</h1><p>'+esc(mode)+'</p><p>'+esc(report['counts'])+'</p><table border="1"><tr><th>ID</th><th>Contrôle</th><th>Verdict</th></tr>'+''.join('<tr>'+''.join('<td>'+esc(r.get(k,''))+'</td>' for k in ('id','title','verdict'))+'</tr>' for r in rows)+'</table>',encoding='utf-8')
    return report

def row(r, id=None, verdict=None):
    v=verdict or r['verdict'];return {'id':id or r['id'],'title':r.get('title',''),'verdict':'NA' if v=='NOT_APPLICABLE' else v,'native_verdict':v,'native':r}

def audit_config(config,out,vendor='auto',lab_fixture=None,cis_python=sys.executable,evidence=None,device_id=None):
    raw=P(config).read_bytes();text=raw.decode('utf-8-sig');actual=detect(text)
    if vendor!='auto' and vendor!=actual:raise ValueError('vendor mismatch')
    vendor=actual;out=P(out).resolve();out.mkdir(parents=True,exist_ok=False,mode=0o700)
    meta={'input_sha256':hashlib.sha256(raw).hexdigest(),'real_equipment_validated':False,'native_contract_preserved':True}
    if vendor=='cisco':
        if lab_fixture or evidence:raise ValueError('Use native Cisco evidence workflow')
        engine=ROOT/'cisco_final/engine'; frozen=out/'input.cfg';frozen.write_bytes(raw)
        subprocess.run([cis_python,str(engine/'audit_cli.py'),'--config',str(frozen),'--mode','partial','--out',str(out/'native')],cwd=engine,check=True)
        subprocess.run([cis_python,'-c','from cli import normalize; import json,sys; from pathlib import Path; print(json.dumps(normalize(Path(sys.argv[1]).read_text(encoding="utf-8-sig"))))',str(frozen)],cwd=engine,stdout=(out/'ir.json').open('w'),check=True)
        r=load(out/'native/partial.json'); rows=[row(x,'CIS-'+x['cis_id'],x['status']) for x in r['controls']]+[row({'id':'CIS-'+i,'verdict':'MANUAL'}) for i in r['manual_controls']];mode='STRICT_PARTIAL';meta['ndts']='NOT_RUN_CONFIG_ONLY'
    else:
        sys.path.insert(0,str(ROOT/'multi'));from mv06c import evaluate;from mv06d import review;from reference.router_contract_v1 import RouterContractV1
        q={};mode='STRICT'
        if lab_fixture:
            profiles=load(ROOT/'multi/profiles_mv06c.json');q=profiles[lab_fixture]['enriched'];ref=ROOT/'multi/samples_mv06c'/(lab_fixture+'.txt')
            if raw!=ref.read_bytes():raise ValueError('LAB fixture bytes mismatch')
            mode='LAB_SYNTHETIC_STATIC'
        args=(text,q.get('cd'),q.get('b'),q.get('a'),q.get('c'))
        if evidence:
            if not device_id:raise ValueError('device_id required')
            ir,d,native,candidates=review(text,P(evidence),device_id,*args[1:]);dump(out/'evidence_candidates.json',candidates)
        else:ir,d,native=evaluate(*args)
        RouterContractV1.model_validate(ir);dump(out/'ir.json',ir);dump(out/'diagnostics.json',d);dump(out/'native.json',native);rows=[row(x) for x in native];meta['ndts']='OUT_OF_SCOPE'
    return render(out,vendor,mode,rows,meta)

def audit_bundle(root,case,as_of,out,cis_python=sys.executable):
    root=P(root).resolve();out=P(out).resolve()
    if not re.fullmatch(r'[A-Za-z0-9_-]{1,80}',case):raise ValueError('invalid case')
    if out.is_relative_to(root):raise ValueError('output inside input')
    inp=root/'cases'/case/'inputs'; manifest=load(inp/'capture_contract.json')
    for x in manifest['captures']:
        if x['command']=='show running-config':
            p=(inp/x['path']).resolve()
            if not p.is_relative_to(inp.resolve()) or detect(p.read_text(encoding='utf-8-sig'))!='cisco':raise ValueError('mixed or unsafe bundle')
    out.mkdir(parents=True,exist_ok=False,mode=0o700);joint=ROOT/'cisco/joint/joint.py'
    subprocess.run([sys.executable,str(joint),'--root',str(root),'--case',case,'--as-of',as_of,'--out',str(out/'native'),'--cis-python',cis_python],check=True)
    r=load(out/'native/joint.json');return render(out,'cisco','JOINT_NATIVE', [row(x) for x in r['controls']],{'execution_status':r['execution_status'],'origin':r['origin'],'real_equipment_validated':False,'native_contract_preserved':True,'native_report':'native/joint.json'})

def main():
    os.umask(0o077);p=argparse.ArgumentParser();s=p.add_subparsers(dest='command',required=True);a=s.add_parser('config');a.add_argument('config',type=P);a.add_argument('--vendor',choices=['auto','cisco','juniper','fortinet'],default='auto');a.add_argument('--lab-fixture');a.add_argument('--evidence',type=P);a.add_argument('--device-id');b=s.add_parser('bundle');b.add_argument('--root',type=P,required=True);b.add_argument('--case',required=True);b.add_argument('--as-of',required=True)
    for x in (a,b):x.add_argument('--out',type=P,required=True);x.add_argument('--cis-python',default=os.environ.get('NETAUDIT_CIS_PYTHON',sys.executable))
    d=vars(p.parse_args());cmd=d.pop('command');r=(audit_config if cmd=='config' else audit_bundle)(**d);print(json.dumps(r['counts']))
if __name__=='__main__':main()
