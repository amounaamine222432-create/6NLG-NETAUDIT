"""Repair only verified generated SQ-T08 fixtures; original sources and IR untouched."""
import argparse, hashlib,json, re, shutil
from pathlib import Path
from collections import defaultdict
from parse_normalize_proxy_v3 import squid,flatten,process
from normalize_proxy_v5 import enrich

def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def dump(p,data):p.parent.mkdir(parents=True,exist_ok=True);p.write_text(json.dumps(data,ensure_ascii=False,indent=2)+'\n')
def main():
 ap=argparse.ArgumentParser();ap.add_argument('--root',type=Path,default=Path.cwd());a=ap.parse_args();root=a.root.resolve();src=root/'output/ir_v5';out=root/'output/ir_validation';fixed=root/'output/repaired_sources';report=[]; flagged=[]; source_hashes={};ir_hashes={}
 paths=sorted(src.rglob('*.json'))
 if not paths:raise SystemExit('No IR V5 files')
 # Preflight before any write. Every old directive must match the local raw file.
 for p in paths:
  ir=json.loads(p.read_text());ir_hashes[p]=sha(p)
  if ir['device']['vendor']!='squid':continue
  bad=[d for d in ir['directives'] if d['name']=='http_access' and 'blockedhttp_access' in d['args']]
  if not bad:continue
  rel=Path(ir['source']);raw=(root/rel).resolve()
  if not raw.is_relative_to(root) or not re.fullmatch(r'corpus/synthetic/squid/SQ-T08-\d\d/squid\.conf',rel.as_posix()) or ir.get('kind')!='synthetic' or len(bad)!=1:
   flagged.append({'ir':str(p.relative_to(root)),'reason':'not a verified generated template anomaly'});continue
  if not raw.is_file():flagged.append({'ir':str(p.relative_to(root)),'reason':'raw source unavailable'});continue
  original=raw.read_text();old=list(flatten(squid(original,rel.as_posix())))
  if old!=ir['directives']:flagged.append({'ir':str(p.relative_to(root)),'reason':'original source and IR differ'});continue
  changed,n=re.subn(r'(?m)^http_access deny blockedhttp_access ((?:allow (?:clients|all))|(?:deny all))\s*$',r'http_access deny blocked\nhttp_access \1',original)
  if n!=1:flagged.append({'ir':str(p.relative_to(root)),'reason':'exact repair pattern absent or repeated'});continue
  # regex may consume newline if blank lines; preserve newline and avoid merging any following directive.
  source_hashes[raw]=sha(raw);report.append((p,ir,raw,changed))
 if flagged:
  dump(root/'output/corpus_repair_blockers.json',flagged)
  raise SystemExit('Repair aborted: inspect output/corpus_repair_blockers.json; originals unchanged')
 if out.exists():
  # Never silently remove user's data. Overwrite only copies from the same input dataset.
  existing={x.relative_to(out) for x in out.rglob('*.json')};expected={x.relative_to(src) for x in paths}
  if existing-expected:raise SystemExit('Unexpected JSON files in output/ir_validation; move directory before retry')
 for p in paths:
  dest=out/p.relative_to(src);dest.parent.mkdir(parents=True,exist_ok=True);shutil.copy2(p,dest)
 records=[]
 for p,ir,raw,text in report:
  target=fixed/Path(ir['source']);target.parent.mkdir(parents=True,exist_ok=True);target.write_text(text)
  _,new=process(target,'squid',root,'synthetic');new=enrich(new)
  assert not any('blockedhttp_access' in d['args'] for d in new['directives'])
  assert len(new['directives'])==len(ir['directives'])+1
  assert not new['issues'] and not new['classification_diagnostics']
  new['repair_provenance']={'original_source':ir['source'],'original_sha256':source_hashes[raw],'repaired_sha256':sha(target),'reason':'Jinja2 trim_blocks removed newline after conditional http_access'}
  dump(out/p.relative_to(src),new)
  records.append({'id':p.stem,**new['repair_provenance'],'corrected_source':str(target.relative_to(root))})
 assert all(sha(p)==h for p,h in ir_hashes.items()) and all(sha(p)==h for p,h in source_hashes.items())
 hashes=defaultdict(list)
 for p in out.rglob('*.json'):
  ir=json.loads(p.read_text());origin=ir.get('repair_provenance',{}).get('original_source',ir['source']);raw=root/ir['source']
  if origin.startswith('corpus/synthetic/') and raw.is_file():hashes[sha(raw)].append(Path(origin).parent.name)
 result={'synthetic_sources_hashed':sum(map(len,hashes.values())),'synthetic_unique_sources':len(hashes),'duplicate_groups':[sorted(v) for v in hashes.values() if len(v)>1],'input_irs':len(paths),'output_irs':len(list(out.rglob('*.json'))),'repaired':len(records),'originals_unchanged':True,'native_validation':'NOT_RUN','repairs':records};dump(root/'output/corpus_repair_report.json',result);print(json.dumps({k:v for k,v in result.items() if k!='repairs'},indent=2))
if __name__=='__main__':main()
