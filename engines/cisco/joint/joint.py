#!/usr/bin/env python3
"""NetAudit joint orchestrator. Independent engines, shared raw capture provenance."""
import argparse, collections, csv, datetime, hashlib, html, json, os, pathlib, re, shutil, subprocess, sys, tempfile, zipfile
P=pathlib.Path; ROOT=P(__file__).resolve().parent
V={'PASS','FAIL','UNKNOWN','NOT_APPLICABLE','NO_INSTANCE'}
def unique(pairs):
 d={}
 for k,v in pairs:
  if k in d: raise ValueError('duplicate JSON key: '+k)
  d[k]=v
 return d
def load(p):return json.loads(P(p).read_text(encoding='utf-8-sig'),object_pairs_hook=unique,parse_constant=lambda x: (_ for _ in ()).throw(ValueError(x)))
def dump(p,o):P(p).write_text(json.dumps(o,ensure_ascii=False,indent=2,allow_nan=False)+'\n',encoding='utf-8')
def sha(p):return hashlib.sha256(P(p).read_bytes()).hexdigest()
def safe_path(root,rel):
 if not isinstance(rel,str) or not rel or '\\' in rel or ':' in rel:raise ValueError('unsafe relative path')
 q=pathlib.PurePosixPath(rel)
 if q.is_absolute() or '..' in q.parts or q.as_posix()!=rel or rel=='.':raise ValueError('unsafe relative path')
 p=root/q
 if not p.resolve().is_relative_to(root.resolve()):raise ValueError('path escape')
 return p
def verify_distribution():
 manifest=load(ROOT/'distribution_manifest.json');seen=set()
 for item in manifest['files']:
  path=item['path'];p=safe_path(ROOT,path)
  if path in seen or p.is_symlink() or p.stat().st_size!=item['size'] or sha(p)!=item['sha256']:raise ValueError('distribution integrity: '+path)
  seen.add(path)
 required={'joint.py','engines/ndts_qualification.zip','engines/cis_qualification.zip','qualify_joint.py','run_p6c.sh','select_cis_python.py','final_gate.py','joint_oracles.json','README.md','tests/test_joint.py'}
 if not required<=seen:raise ValueError('distribution manifest incomplete')
 return len(seen)
def extract(z,d):
 d.mkdir(parents=True,exist_ok=False)
 with zipfile.ZipFile(z) as f:
  names=f.namelist()
  if len(names)!=len(set(names)) or f.testzip():raise ValueError('archive integrity')
  for n in names:
   p=safe_path(d,n.rstrip('/'))
   if (f.getinfo(n).external_attr>>16)&0o170000==0o120000:raise ValueError('unsafe archive')
   if n.endswith('/'):p.mkdir(parents=True,exist_ok=True)
   else:p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(f.read(n))
def prep(work):
 n=work/'ndts';c=work/'cis';p=work/'p5';engine=work/'cis_engine'
 extract(ROOT/'engines/ndts_qualification.zip',n);extract(ROOT/'engines/cis_qualification.zip',c)
 extract(n/'p5_corrected.zip',p);extract(c/'reference/cis90_p0_source.zip',engine)
 subprocess.run([sys.executable,str(n/'verify_distribution.py')],cwd=n,check=True)
 for line in (c/'SHA256SUMS').read_text().splitlines():
  digest,path=line.split(None,1);path=path.lstrip(' *').removeprefix('./');f=safe_path(c,path)
  if sha(f)!=digest:raise ValueError('CIS distribution integrity')
 # verify original archive manifests using their own validators
 subprocess.run([sys.executable,'-c','from qualify_final import verify; import pathlib,sys; print(verify(pathlib.Path(sys.argv[1]),pathlib.Path(sys.argv[2])))',str(p),str(n/'p5_corrected.zip')],cwd=n,check=True)
 subprocess.run([sys.executable,'-c','from qualify_cis90 import verify_source_archive,reference_data; verify_source_archive(); reference_data()'],cwd=c,check=True)
 return n,c,p,engine
def run(cmd,cwd,env,log,timeout=300):
 with P(log).open('wb') as f:r=subprocess.run(cmd,cwd=cwd,env=env,stdout=f,stderr=subprocess.STDOUT,timeout=timeout)
 if r.returncode:raise RuntimeError('engine exit '+str(r.returncode)+'; local log: '+str(log))
def catalog(c,p):
 ids=load(c/'reference/controls.json'); nd=load(p/'catalog.json')
 with zipfile.ZipFile(c/'reference/cis90_p0_source.zip') as z:
  static=json.loads(z.read('phase1_source_review/source_registry_90.json'))['controls']
 titles={r['cis_id']:r['title'] for r in static}
 if isinstance(nd,dict):nd=nd.get('rules',[])
 out=[{'id':'CIS-'+i,'engine':'CIS90','manual':False,'title':titles[i],'family':i.split('.')[0]} for i in ids['automated']]+[{'id':'CIS-'+i,'engine':'CIS90','manual':True,'title':titles[i],'family':i.split('.')[0]} for i in ids['manual']]+[{'id':r['id'] if 'id' in r else r['rule_id'],'engine':'NDTS110','manual':False,'title':r.get('title'),'description':r.get('description'),'family':r.get('family'),'scope_type':r.get('scope')} for r in nd]
 if len(out)!=200 or len({r['id'] for r in out})!=200 or sum(r['manual'] for r in out)!=3:raise ValueError('catalog coverage')
 return out
def aggregate(values):
 # Conservative rollup, no promotion of NO_INSTANCE or missing data to compliance.
 if any(x not in V for x in values):raise ValueError('unknown verdict')
 if 'FAIL' in values:return 'FAIL'
 if not values or 'UNKNOWN' in values or 'NO_INSTANCE' in values:return 'UNKNOWN'
 if 'PASS' in values:return 'PASS'
 return 'NOT_APPLICABLE'
def source_refs(x):
 if isinstance(x,dict):
  if 'source_id' in x:yield x['source_id']
  for v in x.values():yield from source_refs(v)
 elif isinstance(x,list):
  for v in x:yield from source_refs(v)
def index_sources(ir,manifest,source_root,case):
 # Map source_id to the exact frozen CLI capture used by both engines, not by name alone.
 rows={}
 for row in manifest['captures']:
  rel=row['path'];f=safe_path(source_root,rel)
  if sha(f)!=row['sha256']:raise ValueError('capture digest mismatch')
  sid=hashlib.sha256(('cases/'+case+'/inputs/'+rel).encode()).hexdigest()
  if sid in rows:raise ValueError('duplicate source ID')
  rows[sid]=row
 index={}
 for g in ir['networks']:
  for sid,src in g['sources'].items():
   if sid in index or sid not in rows:raise ValueError('source identity mismatch')
   row=rows[sid]
   for k in ('device','snapshot','command','sha256','captured_at'):
    if src.get(k)!=row.get(k):raise ValueError('source provenance mismatch: '+k)
   if src.get('origin')!=manifest['origin']:raise ValueError('source origin mismatch')
   index[sid]={**{k:row[k] for k in ('device','snapshot','command','sha256','captured_at','identity_attested','complete','snapshot_attested')},'scope':g['scope'],'origin':manifest['origin'],'path':row['path']}
 if set(index)!=set(rows):raise ValueError('missing source provenance')
 return index

def validate_cis(report,mode='partial'):
 for field,counts in [('status','counts'),('conditional_status','conditional_counts')]:
  actual={v:sum(r[field]==v for r in report['controls']) for v in ('PASS','FAIL','UNKNOWN','NOT_APPLICABLE')}
  if report[counts]!=actual:raise ValueError('CIS count mismatch')
 if report['partial_config'] is not (mode=='partial') or report.get('completeness_verified') is not False:raise ValueError('CIS mode or attestation')
 if mode=='partial' and (report['completeness_declared'] or report['ios15_defaults_assumed'] or any(r['conditional_only'] or r['status']!=r['conditional_status'] for r in report['controls'])):raise ValueError('unexpected CIS assumptions')
 if report['conditional_changes']!=sum(r['conditional_only'] for r in report['controls']):raise ValueError('conditional count mismatch')

def combine(reg,nd,ir,temporal,cis,expected_targets):
 by={r['id']:[] for r in reg}; auto={r['id'] for r in reg if r['engine']=='CIS90' and not r['manual']}; manual={r['id'] for r in reg if r['manual']}; ndids=set(by)-auto-manual
 if len(reg)!=200 or len(by)!=200 or len(auto)!=87 or len(manual)!=3 or len(ndids)!=110:raise ValueError('catalog coverage')
 if len(set(expected_targets))!=len(expected_targets):raise ValueError('duplicate target')
 got=set(); sources={}
 for g in ir['networks']:
  key=(g['scope'],g['snapshot'])
  if key in sources:raise ValueError('duplicate IR network')
  sources[key]=set(g['sources'])
 if {(g['scope'],g['snapshot']) for g in nd['networks']}!=set(sources) or len(nd['networks'])!=len(sources):raise ValueError('NDTS scope mismatch')
 for g in nd['networks']:
  ids=[r['rule_id'] for r in g['rules']]
  if set(ids)!=ndids or len(ids)!=len(ndids):raise ValueError('NDTS coverage')
  for r in g['rules']:
   rid=r['rule_id']
   if rid.startswith('NDTS-10.'):continue
   if r['verdict'] not in V or any(i['verdict'] not in V for i in r['instances']):raise ValueError('NDTS verdict')
   if len({json.dumps(i['key'],sort_keys=True) for i in r['instances']})!=len(r['instances']):raise ValueError('duplicate NDTS instance')
   refs=list(source_refs(r.get('instances',[])))
   if not set(refs)<=sources[(g['scope'],g['snapshot'])]:raise ValueError('dangling NDTS reference')
   if r['verdict']=='PASS' and (not r['instances'] or any(i['verdict'] not in ('PASS','NOT_APPLICABLE') for i in r['instances'])):raise ValueError('NDTS PASS without sufficient native instances')
   by[rid].append({'scope':g['scope'],'snapshot':g['snapshot'],'verdict':r['verdict'],'reason':r.get('reason'),'instances':[{'key':i['key'],'verdict':i['verdict'],'reason':i.get('reason'),'refs':i.get('refs',[])} for i in r['instances']]})
 if temporal:
  allsrc=set().union(*sources.values()) if sources else set()
  seen=set()
  for i in temporal['instances']:
   rid=i['rule_id'];ik=(rid,json.dumps(i['key'],sort_keys=True))
   if ik in seen:raise ValueError('duplicate temporal instance')
   seen.add(ik)
   if rid not in ndids or not rid.startswith('NDTS-10.') or i['verdict'] not in V:raise ValueError('temporal instance')
   if not set(source_refs(i.get('refs',[])))<=allsrc:raise ValueError('dangling temporal reference')
   by[rid].append({'key':i['key'],'verdict':i['verdict'],'reason':i.get('reason'),'refs':i.get('refs',[]),'scope_type':i.get('scope_type')})
 for entry in cis:
  target=tuple(entry['target']);r=entry['report']; got.add(target);validate_cis(r)
  ids=['CIS-'+x['cis_id'] for x in r['controls']]
  if set(ids)!=auto or len(ids)!=len(auto) or {'CIS-'+x for x in r['manual_controls']}!=manual:raise ValueError('CIS coverage')
  for x in r['controls']:
   if x['status'] not in V-{'NO_INSTANCE'} or x['conditional_status'] not in V-{'NO_INSTANCE'}:raise ValueError('CIS verdict')
   if x['status']!=x['conditional_status'] and not (x['conditional_only'] and x['assumptions'] and x['conditional_source']):raise ValueError('unlabelled conditional verdict')
   by['CIS-'+x['cis_id']].append({'snapshot':target[0],'device':target[1],'input_sha256':entry['sha256'],'source_id':entry.get('source_id'),'provenance':entry.get('provenance','SYNTHETIC_IR_SMOKE'),'verdict':x['status'],'conditional_verdict':x['conditional_status'],'assumptions':x.get('assumptions',[]),'reason':x.get('reason'),'conditional_reason':x.get('conditional_reason'),'conditional_source':x.get('conditional_source'),'evidence_origin':x.get('evidence_origin'),'applicability':x.get('applicability'),'ir_paths':x.get('ir_paths',[])})
 if len(got)!=len(cis) or not got<=set(expected_targets):raise ValueError('CIS target mismatch')
 rows=[]
 for item in reg:
  rid=item['id']; details=by[rid]; vals=[d['verdict'] for d in details]
  if item['engine']=='CIS90' and got!=set(expected_targets):vals.append('UNKNOWN')
  # Temporal instances cannot prove completeness across the whole network.
  if rid.startswith('NDTS-10.') and details:vals.append('UNKNOWN')
  if item['engine']=='CIS90' and any(d.get('provenance')=='UNATTESTED_CAPTURE' for d in details):vals.append('UNKNOWN')
  rows.append({**item,'verdict':'MANUAL' if item['manual'] else aggregate(vals),'details':details})
 return {'schema_version':'netaudit-joint/1','catalog_count':len(rows),'counts':dict(collections.Counter(r['verdict'] for r in rows)),'cis_targets_expected':len(expected_targets),'cis_targets_executed':len(got),'controls':rows,'limitations':['No global compliance percentage: heterogeneous scopes and unknown enumeration.','CIS strict verdict is authoritative for the joint rollup; conditional verdict retained separately.','NDTS native scope verdicts retained; temporal instance PASS does not imply global PASS.','Manual controls not evaluated.']}
def render(report,out):
 esc=lambda s:html.escape(str(s),quote=True)
 text='<!doctype html><html lang="fr"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>NetAudit — Audit conjoint</title><style>\n :root{font-family:system-ui,sans-serif;color:#17334a;background:#f4f7fa}body{max-width:1280px;margin:auto;padding:28px}header{background:#17334a;color:white;border-radius:12px;padding:22px}h1{margin:0;font-size:28px}header p{margin:8px 0 0}.summary{display:flex;gap:12px;flex-wrap:wrap;margin:20px 0}.metric{background:white;border:1px solid #dce4ea;border-radius:10px;padding:13px 18px;min-width:100px}.metric b{display:block;font-size:25px}section{background:white;border:1px solid #dce4ea;border-radius:10px;padding:16px;margin:16px 0}.note{font-size:14px;color:#475b69}table{border-collapse:collapse;width:100%;background:white;font-size:14px}td,th{border-bottom:1px solid #e2e8ee;text-align:left;padding:10px;vertical-align:top}th{background:#e5edf4;position:sticky;top:0}tr:hover td{background:#f8fafc}.verdict{font-weight:700;white-space:nowrap}.PASS{color:#176b44}.FAIL{color:#ac2c31}.UNKNOWN{color:#8b5907}.MANUAL,.NOT_APPLICABLE{color:#56616d}pre{white-space:pre-wrap;overflow-wrap:anywhere;max-height:420px;overflow:auto;background:#f4f7fa;padding:12px}details summary{cursor:pointer}nav a{color:#245b86;margin-right:12px}@media(max-width:720px){body{padding:12px}table{display:block;overflow:auto}td,th{min-width:75px}}\n </style><header><h1>NetAudit · Audit conjoint</h1>'
 text+='<p>'+esc(report['execution_status'])+' · '+esc(report.get('origin',''))+' · '+esc(report.get('case',''))+'</p></header><div class="summary">'
 for v,n in [('Contrôles',report['catalog_count']),*sorted(report['counts'].items())]:text+='<div class="metric">'+esc(v)+'<b>'+esc(n)+'</b></div>'
 text+='</div><section><h2>Contexte et réserves</h2><p>Cibles CIS : '+esc(report['cis_targets_executed'])+' / '+esc(report['cis_targets_expected'])+' · Captures : '+esc(report.get('capture_count',''))+' · Mêmes captures : '+esc(report.get('shared_capture_execution',False))+'</p><ul class="note">'+''.join('<li>'+esc(v)+'</li>' for v in report['limitations'])+'</ul></section><nav><a href="#cis">CIS90</a><a href="#ndts">NDTS110</a><a href="joint.json">JSON détaillé</a><a href="joint.csv">CSV</a><a href="evidence_index.json">Index des preuves</a></nav>'
 for engine,anchor in [('CIS90','cis'),('NDTS110','ndts')]:
  text+='<section id="'+anchor+'"><h2>'+engine+'</h2><table><thead><tr><th>Contrôle</th><th>Intitulé</th><th>Verdict consolidé</th><th>Observations</th></tr></thead><tbody>'
  for r in report['controls']:
   if r['engine']!=engine:continue
   details='<details><summary>'+str(len(r['details']))+' observation(s)</summary><pre>'+esc(json.dumps(r['details'],ensure_ascii=False,indent=2))+'</pre></details>' if r['details'] else '—'
   text+='<tr><td>'+esc(r['id'])+'</td><td>'+esc(r.get('title') or r.get('description') or '')+'</td><td class="verdict '+esc(r['verdict'])+'">'+esc(r['verdict'])+'</td><td>'+details+'</td></tr>'
  text+='</tbody></table></section>'
 P(out).write_text(text+'</html>',encoding='utf-8')
def write_csv(report,p):
 with P(p).open('w',encoding='utf-8-sig',newline='') as f:
  w=csv.DictWriter(f,fieldnames=['id','engine','title','verdict','observations','manual']);w.writeheader()
  for r in report['controls']:
   row={k:r.get(k,'') for k in ('id','engine','title','verdict','manual')};row['observations']=len(r['details'])
   for k,v in row.items():
    if isinstance(v,str) and v.lstrip().startswith(('=','+','-','@','\t','\r')):row[k]="'"+v
   w.writerow(row)

def audit(args,runtime,work):
 # Entry point for a verified, isolated runtime, shared by CLI and qualification.
 os.umask(0o077)
 out=args.out.resolve()
 if args.root and out.is_relative_to(args.root.resolve()):raise ValueError('output outside input required')
 if args.case and not re.fullmatch(r'[A-Za-z0-9_-]{1,80}',args.case):raise ValueError('invalid case')
 out.mkdir(parents=True,exist_ok=False);os.chmod(out,0o700)
 n,c,p,e=runtime;reg=catalog(c,p);dump(out/'registry.json',reg)
 root=args.root.resolve() if args.root else p/'examples/temporal_demo';case=args.case or 'temporal';stamp=args.as_of or ('2026-12-15T10:05:00+01:00' if not args.root else None)
 if not stamp or datetime.datetime.fromisoformat(stamp).tzinfo is None:raise ValueError('as-of with timezone required')
 if out.is_relative_to(root):raise ValueError('output outside input required')
 # Freeze input bytes so both engines see identical configuration captures.
 source=root/'cases'/case/'inputs'; frozen=work/'bundle'; dest=frozen/'cases'/case/'inputs'
 if not source.resolve().is_relative_to(root) or any(x.is_symlink() for x in [root/'cases',root/'cases'/case,source,*source.rglob('*')]):raise ValueError('unsafe input')
 shutil.copytree(source,dest);manifest=load(dest/'capture_contract.json'); env={**os.environ,'PYTHONDONTWRITEBYTECODE':'1','PYTHONPATH':os.pathsep.join(str(n/'dependencies'/x) for x in ('P2_FINAL','P3_FINAL','P4_FINAL'))}
 run([sys.executable,str(p/'pipeline.py'),'--root',str(frozen),'--case',case,'--as-of',stamp,'--out',str(out/'ndts')],p,env,out/'ndts.log')
 nd=load(out/'ndts/audit.json');ir=load(out/'ndts/ir.json');tem=load(out/'ndts/temporal_audit.json') if (out/'ndts/temporal_audit.json').exists() else None
 source_index=index_sources(ir,manifest,dest,case);dump(out/'evidence_index.json',source_index)
 device_list=[(g['snapshot'],d) for g in ir['networks'] for d in g['devices']];devices=set(device_list);configs=collections.defaultdict(list)
 if len(devices)!=len(device_list):raise ValueError('ambiguous device/snapshot scope')
 for row in manifest['captures']:
  if row['command']=='show running-config':configs[(row['snapshot'],row['device'])].append(row)
 if not set(configs)<=devices:raise ValueError('config scope mismatch')
 entries=[];failures=[]; (out/'cis').mkdir(); cisenv={**os.environ,'PYTHONDONTWRITEBYTECODE':'1'}
 if args.local_ir_smoke:
  # Explicitly unrelated synthetic IR, never treated as same-capture qualification.
  syn=work/'smoke.json';syn.write_bytes(subprocess.check_output([args.cis_python,'-c',"from tests_cisco_defaults.test_integration_contract import canonical; import json; print(json.dumps(canonical()))"],cwd=e,env=cisenv))
  target=out/'cis/smoke';run([args.cis_python,str(e/'audit_cli.py'),'--ir',str(syn),'--mode','partial','--out',str(target)],e,cisenv,out/'cis/smoke.log'); entries=[{'target':['SMOKE','SYNTHETIC_IR'],'sha256':sha(syn),'report':load(target/'partial.json')}];devices={('SMOKE','SYNTHETIC_IR')}
 else:
  for i,key in enumerate(sorted(devices)):
   if len(configs[key])!=1:failures.append({'target':key,'reason':'MISSING_OR_AMBIGUOUS_CONFIG'});continue
   row=configs[key][0];src=safe_path(dest,row['path']);target=out/'cis'/str(i)
   sid=hashlib.sha256(('cases/'+case+'/inputs/'+row['path']).encode()).hexdigest()
   if source_index[sid]['sha256']!=row['sha256']:raise ValueError('shared evidence mismatch')
   if sha(src)!=row['sha256']:raise ValueError('shared capture digest')
   try:
    run([args.cis_python,str(e/'audit_cli.py'),'--config',str(src),'--mode','partial','--out',str(target)],e,cisenv,out/'cis'/f'{i}.log')
    m=load(target/'manifest.json');
    if m['input_sha256']!=row['sha256'] or m['input_kind']!='cfg' or set(m['files'])!={'partial.json','partial.csv','partial.html'} or any(sha(safe_path(target,k))!=v for k,v in m['files'].items()):raise ValueError('CIS report digest')
    r=load(target/'partial.json');
    if not r['partial_config'] or r['completeness_declared'] or r['ios15_defaults_assumed']:raise ValueError('unexpected CIS assumptions')
    validate_cis(r)
    if m['reports']['partial']['strict']!=r['counts'] or m['reports']['partial']['conditional']!=r['conditional_counts']:raise ValueError('CIS manifest counts')
    entries.append({'target':key,'sha256':row['sha256'],'source_id':sid,'provenance':'ATTESTED_CAPTURE' if row['identity_attested'] and row['snapshot_attested'] else 'UNATTESTED_CAPTURE','report':r,'native_report':str(target.relative_to(out)/'partial.json')})
   except (RuntimeError,ValueError,OSError,subprocess.TimeoutExpired) as ex:failures.append({'target':key,'reason':str(ex)})
 report=combine(reg,nd,ir,tem,entries,sorted(devices));report.update(execution_status='LOCAL_IR_SMOKE_ONLY' if args.local_ir_smoke else ('JOINT_SYNTHETIC_EXECUTION_PASS' if not failures and devices and manifest['origin']=='SYNTHETIC_FIXTURE' else 'JOINT_EXECUTED_OFFLINE' if not failures and devices else 'JOINT_INCOMPLETE'),origin=manifest['origin'],case=case,as_of=stamp,failures=failures,shared_capture_execution=not args.local_ir_smoke and not failures and bool(devices));report['capture_count']=len(source_index);report['input_contract_sha256']=sha(dest/'capture_contract.json');report['input_policy_sha256']=sha(dest/'security_policy.json');report['cis_execution_index']=[{k:v for k,v in x.items() if k!='report'} for x in entries];dump(out/'joint.json',report);render(report,out/'joint.html');write_csv(report,out/'joint.csv');print(json.dumps({k:v for k,v in report.items() if k!='controls'},indent=2));return 2 if failures or not devices else 0
def main():
 a=argparse.ArgumentParser();a.add_argument('--root',type=P);a.add_argument('--case');a.add_argument('--as-of');a.add_argument('--out',type=P,required=True);a.add_argument('--cis-python',default=os.environ.get('NETAUDIT_CIS_PYTHON',sys.executable));a.add_argument('--local-ir-smoke',action='store_true');args=a.parse_args()
 verify_distribution()
 with tempfile.TemporaryDirectory(prefix='netaudit-joint-') as tmp:
  work=P(tmp);runtime=prep(work);job=work/'job';job.mkdir();return audit(args,runtime,job)
if __name__=='__main__':sys.exit(main())
