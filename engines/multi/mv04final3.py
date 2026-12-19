"""Source-candidate checks. No official certification, no inferred completeness.
Configuration-only observations do not establish effective operational security.
"""
import argparse,csv,json,re
from collections import Counter,defaultdict
from pathlib import Path
from mv04final2 import evaluate as previous, J,F,status,secret
from mv03 import parse_j,parse_f
ROOT=Path(__file__).resolve().parent
J_IDS={'2.1','3.1.2','4.1.3','4.2.2','4.3.2','4.4.1','4.6.1','4.7.2','6.10.10','6.23','6.4.1','6.6.7','6.9.1'}
F_IDS={'2.4.8','3.3'}
# These four checks require evidence not represented by the static capture.
DIAG_J={'2.1','4.1.3','6.9.1'}
DIAG_F={'3.3'}

def evaluate(text,attestation=None):
 ir,d,rows=previous(text,attestation);jun=d['vendor']=='juniper';prefix=J if jun else F
 rec=parse_j(text)[0] if jun else parse_f(text)[0];closed=set((attestation or {}).get('complete_rules',[]))
 def hits(p):return [(n,t[len(p):]) for n,t in rec if t[:len(p)]==p]
 def groups(p):
  out=defaultdict(list)
  for n,t in hits(p):
   if t:out[t[0]].append((n,t[1:]))
  return out
 def field(h,k):
  q=[(n,t[len(k):]) for n,t in h if t[:len(k)]==k];v={tuple(t) for n,t in q};return (next(iter(v)) if len(v)==1 else None),[n for n,t in q]
 def obs(v,ls):return (v,sorted(set(ls)))
 def one(p):return field(rec,p)
 def check_chain(name,algorithm=None,isis=False):
  h=groups(['security','authentication-key-chains','key-chain',name,'key']);ls=[]
  if not h:return False,ls
  ok=True
  for a in h.values():
   s,l=field(a,['secret']);start,m=field(a,['start-time']);alg,k=field(a,['algorithm']);opt,o=field(a,['options']);ls+=l+m+k+o
   ok &= bool(s and secret(list(s)) and start and len(start)==1 and (algorithm is None or alg==(algorithm,)) and (not isis or opt==('isis-enhanced',)))
  return ok,ls
 def absent(p,i):return ('NOT_APPLICABLE','ATTESTED_PROTOCOL_ABSENCE',[]) if prefix+i in closed and not hits(p) else ('UNKNOWN','PROTOCOL_OR_SCOPE_UNATTESTED',[])
 def j_eval(i):
  if i=='2.1':
   ls=[n for n,t in hits(['interfaces','lo0']) if 'filter' in t and ('input' in t or 'input-list' in t)];return [],'FILTER_SEMANTICS_AND_MANUAL_CLASSIFICATION_REQUIRED',ls
  if i=='4.1.3':return [],'GTSM_EFFECTIVE_PEER_TTL_REQUIRED',[n for n,t in hits(['protocols','bgp']) if 'multihop' in t]
  if i=='6.9.1':return [],'ROOT_PASSWORD_COMPLEXITY_NOT_INFERABLE_FROM_HASH',[n for n,t in hits(['system','root-authentication','encrypted-password'])]
  if i in ('6.23','6.4.1'):
   p=['system','pic-console-authentication' if i=='6.23' else 'diag-port-authentication','encrypted-password'];v,ls=one(p)
   # Positive presence criterion only; hardware applicability is external.
   return [obs('PASS' if v and secret(list(v)) and v[0].startswith('$') else 'UNKNOWN',ls)],'HARDWARE_APPLICABILITY_AND_HASH_PRESENCE',ls
  if i=='6.10.10':
   h=hits(['system','services','dhcp'])+hits(['system','services','dhcp-local-server']);ls=[n for n,_ in h]
   return ([obs('PASS',[])] if not h and prefix+i in closed else []),'DHCP_USAGE_POLICY_REQUIRED' if h else 'DHCP_ABSENCE_UNATTESTED',ls
  if i=='6.6.7':
   v,ls=one(['system','login','user','remote','class']);aaa=hits(['system','radius-server'])+hits(['system','tacplus-server']);ls += [n for n,_ in aaa]
   defs=hits(['system','login','class',v[0]]) if v and len(v)==1 else [];ls += [n for n,_ in defs]
   # This evaluates the configured custom template, not remote authorization behavior.
   return [obs('PASS' if aaa and defs and v[0] not in {'super-user','read-only','operator','unauthorized','superuser'} else 'UNKNOWN',ls)],'AAA_EFFECTIVE_AUTHORIZATION_NOT_ATTESTED',ls
  if i=='3.1.2':
   scopes=defaultdict(list)
   for n,t in hits(['interfaces']):
    if len(t)>=3 and t[0].startswith('dl') and t[1]=='unit':scopes[tuple(t[:3])].append((n,t[3:]))
   out=[]
   for h in scopes.values():
    incoming=[n for n,t in h if 'incoming-map' in t and t[0]!='description']
    if not incoming:continue
    v,ls=field(h,['ppp-options','chap','access-profile']);clients=groups(['access','profile',v[0],'client']) if v and len(v)==1 else {};ok=bool(clients)
    for ch in clients.values():
     s,l=field(ch,['chap-secret']);ls+=l;ok &= bool(s and secret(list(s)))
    out.append(obs('PASS' if ok else 'UNKNOWN',incoming+ls))
   if not out and prefix+i in closed and not any(t and t[0].startswith('dl') for n,t in hits(['interfaces'])):out=[obs('PASS',[])]
   return out,'DIALER_SCOPE_OR_CHAP_PROFILE_REQUIRED',[]
  if i in ('4.3.2','4.4.1'):
   p=['protocols','ospf' if i=='4.3.2' else 'ospfv3'];out=[]
   for a in groups(p+['area']):
    for h in groups(p+['area',a,'interface']).values():
     v,ls=field(h,['ipsec-sa']);sa=hits(['security','ipsec','security-association',v[0]]) if v and len(v)==1 else []
     mode,l=field(sa,['mode']);alg,m=field(sa,['manual','direction','bidirectional','algorithm']);key,k=field(sa,['manual','direction','bidirectional','authentication','key']);proto,q=field(sa,['manual','direction','bidirectional','protocol']);ls+=l+m+k+q
     ok=mode==('transport',) and alg==('hmac-sha1-96',) and key and secret(list(key)) and proto==('ah',)
     out.append(obs('PASS' if ok else 'UNKNOWN',ls))
   return out,'IPSEC_SA_REFERENCE_OR_PARAMETERS_REQUIRED',[]
  if i=='4.2.2':
   p=['protocols','isis'];out=[]
   # Interface-level authentication overrides are not resolved here.
   if any(t and t[0]=='interface' and any(x.startswith('authentication') for x in t) for _,t in hits(p)):return [],'ISIS_INTERFACE_OVERRIDE_UNRESOLVED',[]
   for h in groups(p+['level']).values():
    v,ls=field(h,['authentication-key-chain']);ok,l=check_chain(v[0],'hmac-sha-1',True) if v and len(v)==1 else (False,[]);out.append(obs('PASS' if ok else 'UNKNOWN',ls+l))
   return out,'ISIS_KEYCHAIN_OR_ACTIVE_KEY_REQUIRED',[]
  if i=='4.7.2':
   out=[]
   for h in groups(['protocols','ldp','session-group']).values():
    v,ls=field(h,['authentication-key-chain']);a,l=field(h,['authentication-algorithm']);ok,m=check_chain(v[0]) if v and len(v)==1 else (False,[]);out.append(obs('PASS' if ok and a==('aes-128-cmac-96',) else 'UNKNOWN',ls+l+m))
   return out,'LDP_KEYCHAIN_OR_ACTIVE_KEY_REQUIRED',[]
  if i=='4.6.1':
   scopes=defaultdict(list)
   for n,t in hits(['protocols']):
    if 'bfd-liveness-detection' in t and 'description' not in t:
     k=t.index('bfd-liveness-detection');scopes[tuple(t[:k])].append((n,t[k+1:]))
   out=[]
   for h in scopes.values():
    v,ls=field(h,['authentication','key-chain']);a,l=field(h,['authentication','algorithm']);ok,m=check_chain(v[0]) if v and len(v)==1 else (False,[]);out.append(obs('PASS' if ok and a in {('keyed-md5',),('keyed-sha-1',),('meticulous-keyed-md5',),('meticulous-keyed-sha-1',)} else 'UNKNOWN',ls+l+m))
   return out,'BFD_KEYCHAIN_OR_ACTIVE_KEY_REQUIRED',[]
  raise AssertionError(i)
 def f_eval(i):
  g=defaultdict(list)
  for n,p,op,k,v in rec:
   if len(p)==2 and p[1][0]=='edit' and p[0][0]=='config':g[(p[0][1],p[1][1])].append((n,op,k,tuple(v)))
  def fv(h,k):
   v={(op,t) for n,op,q,t in h if q==k};ls=[n for n,op,q,t in h if q==k];return (next(iter(v))[1] if len(v)==1 and next(iter(v))[0]=='set' else None),ls
  if i=='3.3':
   ls=[n for (b,k),h in g.items() if b=='firewall policy' for n,op,q,v in h if q in ('internet-service-src-name','internet-service-name')];return [],'ISDB_OBJECTS_POLICY_ORDER_AND_EFFECTIVE_SCOPE_REQUIRED',ls
  out=[]
  for (b,k),h in g.items():
   if b!='firewall local-in-policy':continue
   st,ls=fv(h,'status');a,l=fv(h,'action');vp,m=fv(h,'virtual-patch');ls+=l+m
   if st==('disable',) or a==('deny',):continue
   v='UNKNOWN'
   if st==('enable',) and a==('accept',):v='FAIL' if vp==('disable',) else 'PASS' if vp==('enable',) else 'UNKNOWN'
   out.append(obs(v,ls))
  return out,'VIRTUAL_PATCH_LICENSE_DATABASE_AND_SCOPE_REQUIRED',[]
 for r in rows:
  i=r['id'][len(prefix):]
  if i not in (J_IDS if jun else F_IDS):continue
  diagnostic=i in (DIAG_J if jun else DIAG_F)
  if not d['audit_candidate_scope_ok'] or (jun and i.startswith('4.') and any(t[:1]==['routing-instances'] for _,t in rec)):
   o,why,ls=[],'UNRESOLVED_EFFECTIVE_SCOPE',[]
  else:o,why,ls=j_eval(i) if jun else f_eval(i)
  v='UNKNOWN';ls=sorted(set(ls+[n for _,l in o for n in l]))
  if not diagnostic:
   if any(x=='FAIL' for x,_ in o):v='FAIL';why='EXPLICIT_SCOPED_VIOLATION'
   # Active keys and licensed virtual patching cannot be proven by configuration inventory alone.
   elif o and all(x=='PASS' for x,_ in o) and r['id'] in closed and i not in {'4.2.2','4.6.1','4.7.2','2.4.8','6.23','6.4.1','6.6.7'}:v='PASS';why='ATTESTED_STATIC_SOURCE_CRITERION'
   elif jun and i in {'4.2.2','4.3.2','4.4.1','4.7.2'} and r['id'] in closed and d['audit_candidate_scope_ok'] and not any(t[:1]==['routing-instances'] for _,t in rec):
    p={'4.2.2':'isis','4.3.2':'ospf','4.4.1':'ospfv3','4.7.2':'ldp'}[i]
    if not hits(['protocols',p]):v='NA';why='ATTESTED_PROTOCOL_ABSENCE'
  r.update(verdict=v,reason=why,lines=ls,implemented=True,evaluation_layer='MV04FINAL3_DIAGNOSTIC_ONLY' if diagnostic else 'MV04FINAL3_PARTIAL',qualification='SOURCE_CANDIDATE_ONLY',instance_observations=[{'instance_index':str(k),'verdict':x,'lines':l} for k,(x,l) in enumerate(o,1)])
 return ir,d,rows

# Reuse previous export layout without changing previous evaluator modules.

def main():
 p=argparse.ArgumentParser();p.add_argument('--out',type=Path,default=ROOT/'results_final3');a=p.parse_args();a.out.mkdir(parents=True,exist_ok=True);summary={};pending={};cat={r['id']:r for r in json.loads((ROOT/'catalogue.json').read_text())}
 for cfg in sorted((ROOT/'samples').glob('*/*.txt')):
  t=cfg.read_text(encoding='utf-8-sig');ir,d,rows=evaluate(t);old=previous(t)[2];o=a.out/cfg.stem;o.mkdir(exist_ok=True)
  for n,x in [('normalized',ir),('diagnostics',d),('audit',rows)]: (o/(n+'.json')).write_text(json.dumps(x,indent=2,ensure_ascii=False)+'\n')
  with (o/'audit.csv').open('w') as f:w=csv.DictWriter(f,fieldnames=list(dict.fromkeys(k for r in rows for k in r)));w.writeheader();w.writerows(rows)
  summary[cfg.stem]={'counts':dict(Counter(r['verdict'] for r in rows)),'before':dict(Counter(r['verdict'] for r in old)),'coverage':dict(Counter(status(r) for r in rows)),'unknown_reasons':dict(Counter(r['reason'] for r in rows if r['verdict']=='UNKNOWN')),'observations':dict(Counter(x['verdict'] for r in rows for x in r.get('instance_observations',[])))}
  for r in rows:
   if status(r) in ('NOT_IMPLEMENTED','DIAGNOSTIC_ONLY'):pending[r['id']]={'id':r['id'],'title':r['title'],'status':status(r),'source':cat[r['id']]['source'],'reference':cat[r['id']]['reference']}
 with (a.out/'pending.csv').open('w') as f:w=csv.DictWriter(f,fieldnames=['id','title','status','source','reference']);w.writeheader();w.writerows(pending.values())
 (a.out/'summary.json').write_text(json.dumps(summary,indent=2)+'\n');print(json.dumps(summary,indent=2))
if __name__=='__main__':main()
