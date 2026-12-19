import json,argparse,re
from pathlib import Path
from collections import Counter
from foundations import NginxEffective,complete,evidence,SCALARS,DEFAULTS
SCALARS.update({'keepalive_timeout','large_client_header_buffers'});DEFAULTS.update({'keepalive_timeout':['75s'],'large_client_header_buffers':['4','8k'],'access_log':['logs/access.log','combined'],'error_log':['logs/error.log','error']})
CAT=json.loads(Path(__file__).with_name('catalog.json').read_text())
def result(status,reason,ev=(),**kw):return dict(status=status,reason=reason,evidence=list(ev),**kw)
def squid(ir,k):
 ds=ir['directives']; rules=[d for d in ds if d['name']=='http_access']; full=complete(ir)
 def finish(ok,reason,items):return result(('PASS' if ok else 'FAIL') if full else 'UNKNOWN',reason if full else 'LOCAL_OBSERVATION_ONLY',map(evidence,items),local_observation=reason)
 if k=='SQ-01':
  # Narrow syntactic subcheck, not proof of reachability or absence of all open-proxy paths.
  bad=[d for d in rules if d['args']==['allow','all']];return finish(not bad,'EXPLICIT_ALLOW_ALL_PRESENT' if bad else 'NO_EXPLICIT_ALLOW_ALL',bad or rules)
 if k=='SQ-02':return finish(bool(rules and rules[-1]['args']==['deny','all']),'FINAL_DENY_ALL_REQUIRED',rules[-1:])
 if k=='SQ-12':
  seen=set();bad=[]
  for d in rules:
   a=tuple(d['args']);
   if a in seen:bad.append(d)
   seen.add(a)
  return finish(not bad,'EXACT_DUPLICATE_CHECK_ONLY',bad or rules)
 if k=='SQ-10':
  logs=[d for d in ds if d['name']=='access_log'];
  if not logs:return result('UNKNOWN','SQUID_VERSION_OR_LOG_DEFAULT_NOT_ESTABLISHED')
  if any(len(d['args'])!=1 and d['args'] and d['args'][0]=='none' for d in logs):return result('UNKNOWN','CONDITIONAL_LOGGING_REQUIRES_ACL_ANALYSIS',map(evidence,logs))
  active=[d for d in logs if d['args'] and d['args'][0] not in ('none','/dev/null','stdio:/dev/null','daemon:/dev/null')]
  return finish(bool(active),'EXPLICIT_LOG_DESTINATION_CHECK_ONLY',logs)
 raise KeyError(k)
def secs(s):
 m=re.fullmatch(r'(\d+)(ms|s|m|h|d)?',s)
 return int(m[1])*{'ms':.001,'s':1,'m':60,'h':3600,'d':86400,None:1}[m[2]] if m else None

def nginx(ir,k,m):
 ctxs=[c for c in m.contexts if c and m.labels[c][-1].split(' ',1)[0] in ('server','location')];full=complete(ir) and not m.fragment_contexts
 if not ctxs:return result('UNKNOWN','NO_COMPLETE_HTTP_SERVICE_CONTEXT')
 # Evaluate narrow static subchecks; local observations never promoted to deployment verdicts.
 checks=[]
 def check(c,name,fn):
  v=m.resolve(c,name); vals=v['values']; status=v['status']; verdict=None
  if status=='UNSPECIFIED' and full and name in ('ssl_certificate','ssl_certificate_key','proxy_ssl_trusted_certificate','proxy_ssl_name','ssl_protocols','proxy_ssl_protocols'):status='EXPLICIT'; vals=[]
  if status in ('EXPLICIT','INHERITED','DEFAULT'):
   try:verdict=fn(vals)
   except (ValueError,IndexError,TypeError):pass
  checks.append(dict(context=m.labels[c],parameter=name,status='UNKNOWN' if verdict is None else 'PASS' if verdict else 'FAIL',resolution=v))
 def exact(v,x):return v==[[x]]
 def timed(v):
  t=secs(v[0][0]);return None if t is None else 0<t<=10
 def error(v):
  if not v:return None
  # local profile accepts info or notice; not exact whole CIS recommendation.
  return any(len(a)>1 and a[0] not in ('/dev/null','stderr') and a[1] in ('info','notice') for a in v)
 def access(v):
  if not v:return None
  if any(a and a[0]=='off' for a in v):return False
  if any(any(x.startswith('if=') for x in a) for a in v):return None
  return any(a and a[0]!='/dev/null' for a in v)
 if k in ('2.4.3','2.4.4','2.5.1','3.2','3.3','EXT-02'):
  name,fn={'2.4.3':('keepalive_timeout',timed),'2.4.4':('send_timeout',timed),'2.5.1':('server_tokens',lambda v:exact(v,'off')),'3.2':('access_log',access),'3.3':('error_log',error),'EXT-02':('autoindex',lambda v:exact(v,'off'))}[k]
  for c in ctxs:
   # No undocumented endpoint exceptions.
   check(c,name,fn)
 elif k in ('5.2.2','5.2.3'):
  for c in ctxs:
   if k=='5.2.2':check(c,'client_max_body_size',lambda v:False if v==[['0']] else True if v and re.fullmatch(r'[1-9]\d*[kKmMgG]?',v[0][0]) else None)
   elif m.labels[c][-1].split(' ',1)[0]=='server':check(c,'large_client_header_buffers',lambda v:True if len(v)==1 and len(v[0])==2 and v[0][0]=='4' and v[0][1].lower() in ('8k','8192') else None)
 elif k=='4.1.2':
  for c in ctxs:
   if m.labels[c][-1].split(' ',1)[0]!='server':continue
   if not any(d['name']=='listen' and ('ssl' in d['args'] or 'quic' in d['args']) for d in m.by[c]):continue
   reject=m.resolve(c,'ssl_reject_handshake')
   if reject['status'] in ('EXPLICIT','INHERITED','DEFAULT') and reject['values']==[['on']]:continue
   for name in ('ssl_certificate','ssl_certificate_key'):check(c,name,lambda v:bool(v and all(a and a[0] for a in v)))
 elif k in ('4.1.10','4.1.4'):
  for c in ctxs:
   if k=='4.1.4' and m.labels[c][-1].split(' ',1)[0]=='server' and any(d['name']=='listen' and ('ssl' in d['args'] or 'quic' in d['args']) for d in m.by[c]):
    check(c,'ssl_protocols',lambda v:exact(v,'TLSv1.3'))
   for d in m.by[c]:
    if d['name']!='proxy_pass' or not d['args']:continue
    target=d['args'][0]
    if target.startswith('https://'):
     if k=='4.1.4':check(c,'proxy_ssl_protocols',lambda v:exact(v,'TLSv1.3'))
     else:
      check(c,'proxy_ssl_verify',lambda v:exact(v,'on'));check(c,'proxy_ssl_trusted_certificate',lambda v:bool(v and v[0]));check(c,'proxy_ssl_name',lambda v:bool(v and v[0]))
    elif not target.startswith('http://'):checks.append(dict(context=m.labels[c],status='UNKNOWN',parameter='proxy_pass',resolution={'reason':'DYNAMIC_OR_UNSUPPORTED_SCHEME','evidence':[evidence(d)]}))
 if not checks:return result('N/A' if full else 'UNKNOWN','NO_OBSERVED_APPLICABLE_SCOPE')
 statuses={x['status'] for x in checks}; ev=[e for x in checks for e in x['resolution'].get('evidence',[])]
 return result('FAIL' if 'FAIL' in statuses else 'UNKNOWN' if 'UNKNOWN' in statuses else 'PASS','STATIC_SUBCHECK_ONLY',ev,contexts=checks)
def audit(ir):
 vendor=ir['device']['vendor'];m=NginxEffective(ir) if vendor=='nginx' else None;out=[]
 for r in CAT:
  if r['vendor']!=vendor:continue
  mode=r['implementation'];k=r['id']
  x=(squid(ir,k) if vendor=='squid' else nginx(ir,k,m)) if mode=='STATIC_SUBCHECK' else result(mode,'EXTERNAL_EVIDENCE_REQUIRED' if mode=='MANUAL' else 'EVALUATOR_NOT_IMPLEMENTED')
  out.append({**r,**x,'full_cis_compliance':'NOT_ASSESSED' if 'official_status' in r else None})
 return out
def main():
 p=argparse.ArgumentParser();p.add_argument('--root',type=Path,default=Path.cwd());a=p.parse_args();base=a.root/'output/ir_v5';out=a.root/'output/audit_mvp'; counts=Counter();rules=Counter();n=0
 for f in sorted(base.rglob('*.json')):
  ir=json.loads(f.read_text()); rr=audit(ir);n+=1;counts.update(x['status'] for x in rr);rules.update((x['id'],x['status']) for x in rr);dest=out/f.relative_to(base);dest.parent.mkdir(parents=True,exist_ok=True);dest.write_text(json.dumps({'source':ir['source'],'results':rr},ensure_ascii=False,indent=2))
 if not n:raise SystemExit('No IR V5 found')
 report={'processed':n,'catalog':len(CAT),'implemented_subchecks':sum(r['implementation']=='STATIC_SUBCHECK' for r in CAT),'counts':dict(counts),'by_rule':{r['id']:{s:v for (k,s),v in rules.items() if k==r['id']} for r in CAT}}; (out/'report.json').write_text(json.dumps(report,indent=2));print(json.dumps({k:v for k,v in report.items() if k!='by_rule'},indent=2))
if __name__=='__main__':main()
