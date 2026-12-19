"""Explicit source-candidate predicates; no inferred completeness or official certification."""
import argparse,csv,json,ipaddress,re
from pathlib import Path
from collections import Counter,defaultdict
from mv04pp import evaluate as previous
from mv03 import parse_j,parse_f
ROOT=Path(__file__).resolve().parent
J='TMA-JUNIPER-JUNOS-'; F='TMA-FORTIGATE-'
# Each predicate below is tied to a source YAML criterion, not a current hardening recommendation.
LISTS={
 '6.10.1.6':('ciphers',{'3des-cbc',*[f'aes{n}-{m}' for n in (128,192,256) for m in ('cbc','ctr')], 'aes128-gcm@openssh.com','aes256-gcm@openssh.com'}),
 '6.10.1.7':('ciphers',{'aes128-gcm@openssh.com','aes256-gcm@openssh.com'}),
 '6.10.1.8':('macs',{f'hmac-sha2-{n}{s}' for n in (256,512) for s in ('','-etm@openssh.com')}),
 '6.10.1.9':('key-exchange',{'curve25519-sha256','ecdh-sha2-nistp256','ecdh-sha2-nistp384','ecdh-sha2-nistp521','group-exchange-sha2'}),
 '6.10.1.10':('key-exchange',{'ecdh-sha2-nistp256','ecdh-sha2-nistp384','ecdh-sha2-nistp521','ecdh-sha2-nistp512'})}
J_IDS=set(LISTS)|{'6.22','6.8.4','6.3.2','6.10.1.11','6.10.1.12','6.10.2.3','6.10.2.6','6.5.1','6.5.2','4.10.1','6.19','3.10','6.10.2.4','6.10.2.5','5.4','5.6','5.7','6.10.5.5'}
# Explicit negative witnesses in enabled security policies; global scope still required for PASS.
F_FIELDS={'2.4.8':('firewall local-in-policy','virtual-patch','disable'), '4.1.1':('ips sensor','scan-botnet-connections','disable'), '4.3.1':('dnsfilter profile','block-botnet','disable'), '4.3.2':('dnsfilter profile','log-all-domain','disable'), '4.5.2':('application list','enforce-default-app-port','disable')}
# Only 4.3.2 evaluates all DNS filter profiles regardless of policy applicability in the source guidance.
F_IDS={'4.3.2'}
def evaluate(text):
 ir,d,rows=previous(text); jun=d['vendor']=='juniper'; records=parse_j(text)[0] if jun else parse_f(text)[0]
 def result(v,why,ls=()): return v,why,sorted(set(ls))
 def unknown(ls=(),why='MISSING_OR_INCOMPLETE_EVIDENCE'):return result('UNKNOWN',why,ls)
 def candidate(ok,ls):return result('PASS' if ok else 'FAIL','EXPLICIT_SOURCE_CANDIDATE_CRITERION',ls)
 def jm(path):
  p=path.split();return [(n,t[len(p):]) for n,t in records if t[:len(p)]==p]
 def vals(path):
  hits=jm(path); out=[]
  for n,t in hits:
   if len(t)>=3 and t[0]=='[' and t[-1]==']': t=t[1:-1]
   elif len(t)!=1:return None,[n for n,t in hits]
   if not t or any(x in ('[',']') or any(c.isspace() for c in x) for x in t):return None,[n for n,t in hits]
   out.extend(t)
  return set(out),[n for n,t in hits]
 def j_eval(i):
  if i in LISTS:
   k,allowed=LISTS[i];v,ls=vals('system services ssh '+k)
   if not v:return unknown(ls)
   # An explicitly forbidden algorithm is a witness. Unknown/new algorithms are not assumed weak.
   bad=v-allowed
   if not bad:return candidate(True,ls)
   known=set().union(*(a for key,a in LISTS.values() if key==k))|{'hmac-md5','hmac-sha1','hmac-sha1-96','arcfour','group1-sha1','group14-sha1','group-exchange-sha1'}
   return candidate(False,ls) if bad&known else unknown(ls,'UNRECOGNIZED_ALGORITHM')
  if i=='6.22':
   ls=[n for n,t in jm('system no-redirects-ipv6') if not t];return candidate(True,ls) if ls else unknown()
  if i=='6.8.4':
   v,ls=vals('system radius-options password-protocol');return candidate(v=={'mschap-v2'},ls) if v and len(v)==1 and v<={'mschap-v2','pap','chap','mschap-v1'} else unknown(ls)
  if i=='6.3.2':
   v,ls=vals('system authentication-order');return candidate(False,ls) if v and 'password' in v else unknown(ls,'AAA_FALLBACK_BEHAVIOR_NOT_ATTESTED')
  if i in ('6.10.1.11','6.10.1.12'):
   v,ls=vals('system services ssh hostkey-algorithm');v=v or set(); required={'no-ssh-dss'} if i.endswith('.11') else {'no-ssh-dss','no-ssh-rsa','no-ssh-ed25519'}
   if any('no-'+x in v for x in v if not x.startswith('no-')):return unknown(ls,'CONFLICTING_HOSTKEY_SETTINGS')
   if (v&{'ssh-dss'} or (i.endswith('.12') and v&{'ssh-rsa','ssh-ed25519'})):return candidate(False,ls)
   return candidate(True,ls) if required<=v and (i.endswith('.11') or 'ssh-ecdsa' in v) else unknown(ls)
  if i=='6.10.2.3':
   ls=[n for n,t in jm('system services web-management https system-generated-certificate') if not t];other=jm('system services web-management https pki-local-certificate')+jm('system services web-management https local-certificate');return candidate(False,ls) if ls and not other else unknown(ls+[n for n,t in other],'CERTIFICATE_IDENTITY_NOT_ATTESTED')
  if i=='6.10.2.6':
   ls=[n for n,t in jm('system services web-management https interface') if t];return unknown(ls,'ALL_MANAGEMENT_LISTENERS_NOT_ATTESTED')
  if i in ('6.5.1','6.5.2'):
   path='system internet-options icmpv'+('4' if i.endswith('1') else '6')+'-rate-limit';hits=jm(path); key='packet-limit' if i.endswith('1') else 'limit'; found=[(n,t[t.index(key)+1]) for n,t in hits if key in t and t.index(key)+1<len(t)];return candidate(True,[n for n,v in found]) if found and len({v for n,v in found})==1 and all(v.isdigit() and int(v)>0 for n,v in found) else unknown([n for n,t in hits])
  if i=='4.10.1':
   h=jm('protocols router-discovery');ls=[n for n,t in h if t==['disable']];return candidate(True,ls) if ls else unknown([n for n,t in h])
  if i in ('6.10.2.4','6.10.2.5'):
   key='idle-timeout' if i.endswith('.4') else 'session-limit'; maximum=15 if i.endswith('.4') else 5
   h=jm('system services web-management session '+key)
   if i.endswith('.5'):h+=jm('system services web-management '+key)
   v={tuple(t) for n,t in h};ls=[n for n,t in h]
   return candidate(1<=int(next(iter(v))[0])<=maximum,ls) if len(v)==1 and len(next(iter(v)))==1 and next(iter(v))[0].isdigit() else unknown(ls)
  if i=='5.4':
   h=jm('snmp client-list');groups=defaultdict(list)
   for n,t in h:
    if len(t)==3 and t[1]=='default':groups[t[0]].append((n,t[2]))
   ls=[n for g in groups.values() if {v for n,v in g}=={'allow'} for n,v in g]
   return candidate(False,ls) if ls else unknown([n for n,t in h],'CLIENT_LIST_INVENTORY_NOT_ATTESTED')
  if i in ('5.6','5.7'):
   h=jm('snmp v3 usm local-engine user');groups=defaultdict(list)
   prefix='privacy-' if i=='5.6' else 'authentication-'; bad={'privacy-des','privacy-3des','privacy-none'} if i=='5.6' else {'authentication-md5','authentication-none'}
   for n,t in h:
    if len(t)>=2 and t[1].startswith(prefix):groups[t[0]].append((n,t[1]))
   ls=[n for g in groups.values() if len({v for n,v in g})==1 for n,v in g if v in bad]
   return candidate(False,ls) if ls else unknown([n for n,t in h],'SNMP_USER_INVENTORY_NOT_ATTESTED')
  if i=='6.10.5.5':
   v,ls=vals('system services rest https cipher-list')
   return candidate(False,ls) if v and any(re.search(r'(?i)(?:rc4|3des|md5|sha1)(?:$|[-_])',x) or x.lower().endswith('-sha') for x in v) else unknown(ls,'REST_CIPHER_POLICY_NOT_ATTESTED')
  if i=='6.19':
   v,ls=vals('system host-name');return candidate(False,ls) if v and len(v)==1 and re.match(r'^(?:juniper|(?:srx|vsrx|mx|ex|qfx|acx|nfx|ptx)[- ]?\d)',next(iter(v)),re.I) else unknown(ls,'MODEL_AND_NAMING_POLICY_NOT_ATTESTED')
  if i=='3.10':
   hits=jm('interfaces lo0 unit 0 family inet filter input');ls=[n for n,t in hits if len(t)==1];names={t[0] for n,t in hits if len(t)==1};return candidate(True,ls) if len(names)==1 and any(t[:4]==['firewall','family','inet','filter'] and len(t)>4 and t[4] in names for n,t in records) else unknown(ls,'FILTER_REFERENCE_NOT_RESOLVED')
  raise AssertionError(i)
 def f_eval(i):
  b,k,bad=F_FIELDS[i];groups=defaultdict(list)
  for n,p,op,q,v in records:
   if len(p)==2 and p[0]==('config',b) and p[1][0]=='edit' and q==k:groups[p].append((n,op,tuple(v)))
  ls=[n for g in groups.values() if len({(op,v) for n,op,v in g})==1 for n,op,v in g if op=='set' and v==(bad,)]
  return candidate(False,ls) if ls else unknown([n for g in groups.values() for n,op,v in g],'PROFILE_INVENTORY_NOT_ATTESTED')
 for r in rows:
  i=r['id'][len(J if jun else F):]
  if i not in (J_IDS if jun else F_IDS):continue
  if r['implemented'] and r.get('evaluation_layer')!='MV04PP_DIAGNOSTIC_ONLY':raise AssertionError(i)
  v,why,ls=(j_eval(i) if jun else f_eval(i)) if d['audit_candidate_scope_ok'] else unknown(why='UNRESOLVED_EFFECTIVE_SCOPE')
  r.update(verdict=v,reason=why,lines=ls,implemented=True,evaluation_layer='MV04FINAL_DIAGNOSTIC_ONLY' if i=='6.10.2.6' and jun else 'MV04FINAL_PARTIAL',qualification='SOURCE_CANDIDATE_ONLY')
 return ir,d,rows

def status(r):
 if r['verdict']=='MANUAL':return 'MANUAL'
 if not r['implemented']:return 'NOT_IMPLEMENTED'
 if 'DIAGNOSTIC_ONLY' in r.get('evaluation_layer',''):return 'DIAGNOSTIC_ONLY'
 return 'CANDIDATE_EVALUATOR'

def main():
 p=argparse.ArgumentParser();p.add_argument('--out',type=Path,default=ROOT/'results_final');a=p.parse_args();a.out.mkdir(parents=True,exist_ok=True);summary={}; pending={}; catalog={x['id']:x for x in json.loads((ROOT/'catalogue.json').read_text())}
 for cfg in sorted((ROOT/'samples').glob('*/*.txt')):
  text=cfg.read_text(encoding='utf-8-sig');ir,d,rows=evaluate(text);old=previous(text)[2];o=a.out/cfg.stem;o.mkdir(exist_ok=True)
  for name,obj in [('normalized',ir),('diagnostics',d),('audit',rows)]: (o/(name+'.json')).write_text(json.dumps(obj,indent=2,ensure_ascii=False)+'\n')
  with (o/'audit.csv').open('w') as f:w=csv.DictWriter(f,fieldnames=list(dict.fromkeys(k for r in rows for k in r)));w.writeheader();w.writerows(rows)
  summary[cfg.stem]={'counts':dict(Counter(r['verdict'] for r in rows)),'before':dict(Counter(r['verdict'] for r in old)),'coverage':dict(Counter(status(r) for r in rows)),'unknown_reasons':dict(Counter(r['reason'] for r in rows if r['verdict']=='UNKNOWN'))}
  for r in rows:
   if status(r) in ('NOT_IMPLEMENTED','DIAGNOSTIC_ONLY'):
    c=catalog[r['id']];pending[r['id']]={'id':r['id'],'title':r['title'],'status':status(r),'source':c['source'],'reference':c['reference']}
 with (a.out/'pending.csv').open('w') as f:w=csv.DictWriter(f,fieldnames=['id','title','status','source','reference']);w.writeheader();w.writerows(pending.values())
 (a.out/'summary.json').write_text(json.dumps(summary,indent=2)+'\n');print(json.dumps(summary,indent=2))
if __name__=='__main__':main()
