"""MV04-FINAL-2: scoped source-candidate evaluation. No official CIS certification.
Completeness is a caller assertion bound to the exact capture hash, not inferred.
No credential values are written to evidence reports.
"""
import argparse,csv,json,hashlib,ipaddress,re
from collections import Counter,defaultdict
from pathlib import Path
from mv04final import evaluate as previous,status,J,F
from mv03 import parse_j,parse_f
ROOT=Path(__file__).resolve().parent
# Remaining predicates for which a limited, explicit configuration criterion is evaluable.
J_IDS={'3.2.1','4.11.1','4.1.1','4.2.1','4.3.1','4.5.1','4.7.1','4.8.1','5.3','5.8','5.9','6.10.2.6','6.10.2.7','6.6.2','6.6.4','6.6.5','6.7.5','6.8.2','6.8.5'}
F_IDS={'2.4.6','4.1.1','4.3.1','4.3.3','4.5.2'}
OOB=re.compile(r'(?:fxp|em|me|jmgmt)0\.0\Z')

def secret(v):return len(v)==1 and bool(v[0]) and not re.search(r'(?i)redacted|fakehash|<[^>]*>|^\*+$|^\$9\$$',v[0])
def ip(v):
 try:return len(v)==1 and bool(ipaddress.ip_address(v[0]))
 except ValueError:return False

def ip_network_token(t):
 if len(t)!=1:return False
 try:return ipaddress.ip_network(t[0],strict=False).prefixlen>0
 except ValueError:return False

def list_values(v):
 if len(v)>2 and v[0]=='[' and v[-1]==']':v=v[1:-1]
 return v if v and all(x not in ('[',']') for x in v) else []

def evaluate(text,attestation=None):
 ir,d,rows=previous(text);jun=d['vendor']=='juniper';prefix=J if jun else F
 digest=hashlib.sha256(text.encode()).hexdigest();attestation=attestation or {}
 if attestation and (attestation.get('sha256')!=digest or not isinstance(attestation.get('complete_rules'),list) or not all(isinstance(x,str) for x in attestation['complete_rules']) or not str(attestation.get('basis','')).strip()):raise ValueError('Attestation invalide ou non liée à la capture')
 closed=set(attestation.get('complete_rules',[])); rec=parse_j(text)[0] if jun else parse_f(text)[0]
 # An attestation is meaningful only for configuration inventory, not operational state.
 def aggregate(i,obs):
  lines=sorted({n for _,_,ls in obs for n in ls});isclosed=prefix+i in closed
  if any(v=='FAIL' for _,v,_ in obs):return 'FAIL','EXPLICIT_SCOPED_VIOLATION',lines
  if obs and isclosed and all(v=='PASS' for _,v,_ in obs):return 'PASS','ATTESTED_INVENTORY_SOURCE_CRITERION',lines
  return 'UNKNOWN','SCOPE_NOT_ATTESTED' if obs and not isclosed else 'MISSING_OR_INCOMPLETE_EVIDENCE',lines
 def jhit(p):return [(n,t[len(p):]) for n,t in rec if t[:len(p)]==p]
 def groups(p):
  out=defaultdict(list)
  for n,t in jhit(p):
   if t:out[t[0]].append((n,t[1:]))
  return out
 def field(h,key,check):
  hits=[(n,t[1:]) for n,t in h if t and t[0]==key];v={tuple(t) for n,t in hits};ls=[n for n,t in hits]
  if len(v)!=1:return 'UNKNOWN',ls
  a=list(next(iter(v)));return ('PASS' if check(a) else 'UNKNOWN'),ls
 def obs_field(g,key,check):return [(str(idx),*field(h,key,check)) for idx,h in enumerate(g.values(),1)]
 def pair(h,a,b):
  va,la=field(h,*a);vb,lb=field(h,*b);return ('PASS' if va==vb=='PASS' else 'UNKNOWN'),la+lb
 def j_eval(i):
  if i in ('6.6.2','6.6.4','6.6.5'):
   g=groups(['system','login','user' if i=='6.6.2' else 'class']);key={'6.6.2':'class','6.6.4':'permissions','6.6.5':'deny-commands'}[i]
   return obs_field(g,key,lambda v: v==['start shell'] if i=='6.6.5' else bool(list_values(v)))
  if i in ('6.8.2','6.8.5'):
   g={ (p,k):h for p in ('radius-server','tacplus-server') for k,h in groups(['system',p]).items()};return obs_field(g,'secret' if i=='6.8.2' else 'source-address',secret if i=='6.8.2' else ip)
  if i=='6.7.5':
   g=groups(['system','ntp','server']);return obs_field(g,'key',lambda v:len(v)==1 and v[0].isdigit() and int(v[0])>0)
  if i in ('5.8','5.9','6.10.2.6','6.10.2.7'):
   paths=[['snmp','interface']] if i.startswith('5.') else [['system','services','web-management',x,'interface'] for x in ('http','https')];out=[]
   for p in paths:
    hits=jhit(p);vs=[x for _,v in hits for x in list_values(v)];ls=[n for n,_ in hits]
    if not vs:continue
    v='PASS'
    if i in ('5.9','6.10.2.7') and any(not OOB.fullmatch(x) for x in vs):v='FAIL' # source naming criterion, not physical isolation proof
    out.append((str(len(out)+1),v,ls))
   # Unrestricted additional web listeners must not disappear from the inventory.
   if not i.startswith('5.'):
    for proto in ('http','https'):
     p=['system','services','web-management',proto]
     if jhit(p) and not jhit(p+['interface']):out.append(('listener-'+proto,'UNKNOWN',[n for n,_ in jhit(p)]))
   return out
  if i=='5.3':
   out=[];clients=groups(['snmp','client-list'])
   for idx,h in enumerate(groups(['snmp','community']).values(),1):
    hits=[(n,t) for n,t in h if t and t[0]=='clients'];valid=[]
    for n,t in hits:
     try:
      net=ipaddress.ip_network(t[1],strict=False)
      if net.prefixlen>0 and len(t)==2:valid.append(n)
     except (ValueError,IndexError):pass
    refs=[(n,t[1]) for n,t in h if len(t)==2 and t[0]=='client-list-name'];ok=False;ls=valid+[n for n,_ in refs]
    if len({k for _,k in refs})==1:
     ch=clients.get(refs[0][1],[]);defs={tuple(t[1:]) for n,t in ch if t and t[0]=='default'};ok=defs=={('restrict',)} and any(ip_network_token(t) for n,t in ch);ls += [n for n,_ in ch]
    # Direct clients: existence of a restrictive address is only partial; default policy not inferred.
    out.append((str(idx),'PASS' if ok else 'UNKNOWN',ls))
   return out
  if i=='3.2.1':
   g=defaultdict(list)
   for n,t in rec:
    if t[:1]==['interfaces'] and 'vrrp-group' in t:
     p=t.index('vrrp-group');
     if p+1<len(t):g[tuple(t[:p+2])].append((n,t[p+2:]))
   return obs_field(g,'authentication-key',secret)
  if i=='4.1.1':
   p=['protocols','bgp'];out=[]
   for group,gh in groups(p+['group']).items():
    for peer,ph in groups(p+['group',group,'neighbor']).items():
     layers=[ph,gh,jhit(p)];v='UNKNOWN';ls=[]
     for h in layers:
      if any(t and t[0]=='authentication-key' for _,t in h):v,ls=field(h,'authentication-key',secret);break
     out.append((str(len(out)+1),v,ls))
   return out
  if i=='4.3.1':
   g={ (a,k):h for a in groups(['protocols','ospf','area']) for k,h in groups(['protocols','ospf','area',a,'interface']).items()};out=[]
   for idx,h in enumerate(g.values(),1):
    hits=[(n,t[2:]) for n,t in h if t[:2]==['authentication','md5']];keys=defaultdict(set)
    for n,t in hits:
     if len(t)==3 and t[1]=='key':keys[t[0]].add(t[2])
     elif len(t)==2:keys[t[0]].add(t[1])
    ok=bool(keys) and all(len(v)==1 and secret(list(v)) for v in keys.values()) and not any(t[:1]==['authentication'] and t[:2]!=['authentication','md5'] for n,t in h)
    out.append((str(idx),'PASS' if ok else 'UNKNOWN',[n for n,t in h if t[:1]==['authentication']]))
   return out
  if i in ('4.11.1','4.7.1','4.8.1'):
   protocol,kind={'4.11.1':('rsvp','interface'),'4.7.1':('ldp','session-group'),'4.8.1':('msdp','peer')}[i];return obs_field(groups(['protocols',protocol,kind]),'authentication-key',secret)
  if i=='4.2.1':
   # A level-level MD5 setting alone cannot establish interface overrides.
   if any('interface' in t and any(k in t for k in ('authentication-type','authentication-key','authentication-key-chain')) for _,t in jhit(['protocols','isis'])):return []
   return [(str(idx),*pair(h,('authentication-type',lambda v:v==['md5']),('authentication-key',secret))) for idx,h in enumerate(groups(['protocols','isis','level']).values(),1)]
  if i=='4.5.1':
   h=jhit(['protocols','rip']);
   if not h or any(t and t[0]=='group' and any(k in t for k in ('authentication-type','authentication-key')) for _,t in h):return []
   return [('global',*pair(h,('authentication-type',lambda v:v==['md5']),('authentication-key',secret))) ]
  raise AssertionError(i)
 def fgroups(b):
  out=defaultdict(list)
  for n,p,op,k,v in rec:
   if len(p)==2 and p[0]==('config',b) and p[1][0]=='edit':out[p[1][1]].append((n,op,k,tuple(v)))
  return out
 def fv(h,k):
  vals={(op,v) for n,op,q,v in h if q==k};ls=[n for n,op,q,v in h if q==k];return (next(iter(vals))[1] if len(vals)==1 and next(iter(vals))[0]=='set' else None),ls
 def f_eval(i):
  if i=='2.4.6':
   out=[]
   for b in ('firewall local-in-policy','firewall local-in-policy6'):
    for h in fgroups(b).values():
     intf,ls=fv(h,'intf');action,la=fv(h,'action');st,lt=fv(h,'status');ok=intf and action in (('accept',),('deny',)) and st==('enable',)
     out.append((str(len(out)+1),'PASS' if ok else 'UNKNOWN',ls+la+lt))
   return out
  # Correlate explicit active, accepting UTM policies to named profiles, never unbound profiles.
  profile,ref,key,good,bad={'4.1.1':('ips sensor','ips-sensor','scan-botnet-connections','block','disable'),'4.3.1':('dnsfilter profile','dnsfilter-profile','block-botnet','enable','disable'),'4.3.3':('dnsfilter profile','dnsfilter-profile',None,None,None),'4.5.2':('application list','application-list','enforce-default-app-port','enable','disable')}[i]
  profiles=fgroups(profile);interfaces=fgroups('system interface');out=[]
  for h in fgroups('firewall policy').values():
   st,ls=fv(h,'status');action,la=fv(h,'action');utm,lu=fv(h,'utm-status');dst,ld=fv(h,'dstintf');svc,lv=fv(h,'service');ls+=la+lu+ld+lv
   if st==('disable',) or action==('deny',):continue
   # WAN-bound policy criterion. Unknown role / service scope must remain unknown.
   if not dst or any(x not in interfaces for x in dst):out.append((str(len(out)+1),'UNKNOWN',ls));continue
   roles=[fv(interfaces[x],'role') for x in dst];ls += [n for _,l in roles for n in l]
   if i!='4.5.2' and all(v in (('lan',),('dmz',)) for v,_ in roles):continue
   applicable=i=='4.5.2' or all(v==('wan',) for v,_ in roles)
   if i=='4.3.1':applicable=applicable and bool(svc and set(svc)&{'ALL','DNS'})
   if not applicable or st!=('enable',) or action!=('accept',):out.append((str(len(out)+1),'UNKNOWN',ls));continue
   name,ln=fv(h,ref);ls+=ln
   if utm==('disable',):v='FAIL' if i in ('4.1.1','4.3.1','4.3.3') else 'UNKNOWN'
   elif utm!=('enable',) or not name or len(name)!=1 or name[0] not in profiles:v='UNKNOWN'
   elif key is None:v='PASS'
   else:
    value,l=fv(profiles[name[0]],key);ls+=l;v='PASS' if value==(good,) else 'FAIL' if value==(bad,) else 'UNKNOWN'
   out.append((str(len(out)+1),v,ls))
  return out
 for r in rows:
  i=r['id'][len(prefix):]
  if i not in (J_IDS if jun else F_IDS):continue
  if not d['audit_candidate_scope_ok'] or (jun and any(t[:1]==['routing-instances'] for _,t in rec) and i.startswith('4.')):obs=[];v,why,ls='UNKNOWN','UNRESOLVED_EFFECTIVE_SCOPE',[]
  else:
   obs=j_eval(i) if jun else f_eval(i);v,why,ls=aggregate(i,obs)
   # Local-in rule source is existential; an explicitly enabled rule suffices for this limited criterion.
   if not jun and i=='2.4.6' and any(x[1]=='PASS' for x in obs):v,why='PASS','EXPLICIT_LOCAL_IN_POLICY_SOURCE_CRITERION'
  r.update(verdict=v,reason=why,lines=ls,implemented=True,evaluation_layer='MV04FINAL2_PARTIAL',qualification='SOURCE_CANDIDATE_ONLY',instance_observations=[{'instance_index':k,'verdict':v1,'lines':sorted(set(l))} for k,v1,l in obs])
 return ir,d,rows

def main():
 p=argparse.ArgumentParser();p.add_argument('--out',type=Path,default=ROOT/'results_final2');a=p.parse_args();a.out.mkdir(parents=True,exist_ok=True);summary={};pending={};cat={r['id']:r for r in json.loads((ROOT/'catalogue.json').read_text())}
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
