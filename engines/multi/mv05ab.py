"""Explicit synthetic lab scope; strict mode is unchanged. No default inference."""
import argparse, hashlib, json, csv
from pathlib import Path
from collections import Counter
from mv04final3 import evaluate as previous, J, F
from mv03 import parse_j, parse_f
ROOT=Path(__file__).resolve().parent
PROTOCOLS={'bgp':['4.1.1'],'isis':['4.2.1','4.2.2','4.2.3','4.2.4','4.2.5','4.2.6','4.2.7'],'ospf':['4.3.1','4.3.2'],'ospfv3':['4.4.1'],'rip':['4.5.1','4.5.2'],'ldp':['4.7.1','4.7.2'],'msdp':['4.8.1'],'rsvp':['4.11.1']}
# Only static account class/permission presence; no operational or OOB assertions.
CLOSED={J+x for x in ('6.6.2','6.6.4')}
def digest(t):return hashlib.sha256(t.encode()).hexdigest()
def evaluate(text,profile=None):
 ir,d,base=previous(text)
 if profile is None:return ir,d,base
 if profile.get('mode')!='LAB' or profile.get('sha256')!=digest(text) or profile.get('vendor')!=d['vendor'] or profile.get('basis')!='synthetic_fixture_inventory':raise ValueError('Invalid lab profile')
 scopes=profile.get('complete_scopes');
 if not isinstance(scopes,list) or any(x not in ('routing','login') for x in scopes):raise ValueError('Invalid scopes')
 if not d['audit_candidate_scope_ok']:return ir,d,base
 if d['vendor']!='juniper':return ir,d,base
 rec,issues=parse_j(text)
 if issues or any(t[0] in ('groups','routing-instances','logical-systems') or any(x in ('apply-groups','apply-groups-except') for x in t) for _,t in rec):return ir,d,base
 closed=sorted(CLOSED) if 'login' in scopes else []
 _,_,candidate=previous(text,{'sha256':digest(text),'complete_rules':closed,'basis':'synthetic fixture login inventory'})
 by={r['id']:r for r in candidate}
 absent={J+i:p for p,ids in PROTOCOLS.items() if not any(t[:2]==['protocols',p] for _,t in rec) for i in ids} if 'routing' in scopes else {}
 for r in base:
  if r['verdict']!='UNKNOWN':continue
  i=r['id'];old=r['reason']
  if i in absent:r.update(verdict='NA',reason='LAB_ATTESTED_PROTOCOL_ABSENCE',lines=[])
  elif i in closed and by[i]['verdict']=='PASS':r.update(by[i])
  else:continue
  r.update(previous_verdict='UNKNOWN',previous_reason=old,qualification='LAB_SOURCE_CANDIDATE_ONLY',evidence_scope=absent.get(i,'login'),evidence_sha256=digest(text))
 return ir,d,base

def main():
 p=argparse.ArgumentParser();p.add_argument('--out',type=Path,required=True);a=p.parse_args();a.out.mkdir(parents=True,exist_ok=True);summary={};changes=[]
 profiles=json.loads((ROOT/'lab_profiles.json').read_text())
 for cfg in sorted((ROOT/'samples').glob('*/*.txt')):
  t=cfg.read_text(encoding='utf-8-sig');ir,d,s=evaluate(t);_,_,l=evaluate(t,profiles[cfg.stem]);o=a.out/cfg.stem;o.mkdir(exist_ok=True)
  for n,x in [('strict',s),('lab',l),('normalized',ir),('diagnostics',d)]: (o/(n+'.json')).write_text(json.dumps(x,indent=2,ensure_ascii=False)+'\n')
  summary[cfg.stem]={k:dict(Counter(r['verdict'] for r in rows)) for k,rows in [('strict',s),('lab',l)]}
  for r,q in zip(s,l):
   if r['verdict']!=q['verdict']:changes.append(dict(sample=cfg.stem,id=r['id'],before=r['verdict'],after=q['verdict'],reason=q['reason']))
 with (a.out/'changes.csv').open('w') as f:w=csv.DictWriter(f,fieldnames=['sample','id','before','after','reason']);w.writeheader();w.writerows(changes)
 (a.out/'summary.json').write_text(json.dumps(summary,indent=2)+'\n');print(json.dumps(summary,indent=2))
if __name__=='__main__':main()
