"""Static subchecks, never a full CIS certification. No network or config execution."""
import argparse,json,re,ipaddress
from pathlib import Path
from collections import Counter
import legacy as L
from acl_partition import evaluate_partition
from foundations import SquidACL,NginxEffective,SCALARS,FAMILIES,DEFAULTS,EMPTY_DEFAULTS,complete,evidence
CAT=L.CAT
SCALARS.update('ssl_stapling ssl_stapling_verify proxy_ssl_certificate proxy_ssl_certificate_key satisfy limit_conn_dry_run limit_req_dry_run ssl_reject_handshake'.split())
DEFAULTS.update({'limit_conn_dry_run':['off'],'limit_req_dry_run':['off'],'ssl_reject_handshake':['off']})
DEFAULTS.update({'ssl_stapling':['off'],'ssl_stapling_verify':['off'],'satisfy':['all'],'ssl_protocols':['TLSv1.2','TLSv1.3']})
# TLS default varies by version; do not assert it without version evidence.
DEFAULTS.pop('ssl_protocols',None)
FAMILIES.update({n:{n} for n in ('proxy_hide_header','proxy_pass_header')})
EMPTY_DEFAULTS.update(('proxy_hide_header','proxy_pass_header','proxy_set_header'))
POL=json.loads(Path(__file__).with_name('policy.json').read_text())
MANUAL={'1.1.1','1.2.1','1.2.2','2.2.1','2.2.2','2.2.3','2.3.1','2.3.2','2.3.3','2.5.2','4.1.3','4.1.6'}
ADV_MANUAL={'SQ-03':'Analyse exhaustive des réseaux autorisés et des exceptions','SQ-04':'Preuve de couverture des ACL masquées non triviales','SQ-05':'Intersection complète et politique de priorité des ACL','SQ-09':'Politique d’authentification et état du helper','SQ-15':'Liste organisationnelle des destinations sensibles et analyse des ACL','SQ-16':'Couverture des destinations locales, DNS et exceptions','SQ-17':'Chaîne de confiance, exceptions et état TLS sortant','SQ-18':'Version Squid/OpenSSL et protocoles effectivement négociables','SQ-19':'Seuils de ressources adaptés au service','SQ-20':'Politique de confidentialité et exceptions','2.1.1':'Inventaire des modules et justification métier','2.4.2':'Sélection des virtual hosts et test Host/SNI','2.5.3':'Priorité des locations et test des fichiers cachés','3.1':'Politique des champs journalisés et contrôle des données sensibles','4.1.5':'Expansion des suites OpenSSL et politique TLS 1.3','5.1.1':'Politique IP et vérification de tous les chemins','5.1.2':'Méthodes autorisées et sémantique des locations','EXT-03':'Inventaire des interfaces administratives et preuve de restriction','EXT-04':'Inventaire des chemins sensibles et règles effectives','EXT-06':'Analyse des conflits et des surcharges selon politique'}
REVIEW=dict(ADV_MANUAL); ADV_MANUAL.clear()
REVIEW.update({'1.1.1':'nginx -V : version et modules installés','1.2.1':'apt-cache policy nginx : provenance et confiance des dépôts','1.2.2':'Comparer version installée et version corrigée disponible','2.2.1':'id du compte worker et vérification des privilèges','2.2.2':'passwd -S du compte worker','2.2.3':'getent passwd du compte worker','2.3.1':'stat des propriétaires des fichiers de configuration','2.3.2':'stat des permissions de fichiers et répertoires','2.3.3':'stat du fichier PID réel','2.5.2':'Tester les réponses et lire les pages personnalisées','4.1.3':'stat des clés privées réelles','4.1.6':'Vérifier paramètres et négociation TLS 1.3','4.1.2':'Vérifier chaîne, dates, identité et confiance du certificat réel','4.1.10':'Vérifier CA, identité effective et négociation avec le backend','4.1.7':'Vérifier support OCSP et réponse stapled','4.1.8':'Contrôler HSTS sur réponses réelles, exceptions et héritage','3.4':'Vérifier la chaîne de confiance et le traitement des IP par le backend'})
# Partial pattern checks are not presented as a full implementation of these controls.
def res(s,r,ds=(),**kw):return L.result(s,r,[evidence(d) for d in ds],**kw)
def local(ir,ok,reason,ds=(),**kw):return res(('PASS' if ok else 'FAIL') if complete(ir) else 'UNKNOWN',reason if complete(ir) else 'LOCAL_OBSERVATION_ONLY',ds,local_observation=reason,**kw)
def squid(ir,k):
 ds=ir['directives']; rules=[d for d in ds if d['name']=='http_access']; acl=[d for d in ds if d['name']=='acl' and len(d['args'])>=3]; defs={d['args'][0] for d in acl}
 if k in ('SQ-01','SQ-02','SQ-10','SQ-12'):return L.squid(ir,k)
 if k in ('SQ-04','SQ-05'):
  partition,partition_reason=evaluate_partition(ir)
  if partition is not None:
   bad=[rules[i] for i in partition['shadowed']] if k=='SQ-04' else []
   witnesses=partition['conflicts'] if k=='SQ-05' else []
   return local(ir,not (bad or witnesses),partition_reason,bad or rules,witnesses=witnesses,partition_cells=partition['partition_cells'],semantic_scope='supported static predicates, abstract request space; intentional policy exceptions require review')
  seen={}; bad=[]; terminal=False; earlier=[]; witnesses=[]
  analyzer=SquidACL(ir)
  for d in rules:
   a=d['args']; key=tuple(sorted(set(a[1:])))
   if len(a)<2:continue
   if k=='SQ-04' and (terminal or any(set(prev)<=set(key) for prev in seen)):bad.append(d)
   if k=='SQ-05':
    if key in seen and seen[key]!=a[0]:bad.append(d)
    if a[0]=='deny' and a[1:]!=['all']:
     # Produce concrete witness for simple src/port/domain/method combinations.
     # Earlier allow must be the first matching rule; an intentional exception
     # is not automatically a security violation outside this lab policy.
     for prev in earlier:
      if prev['args'][0]!='allow':continue
      req={};supported=True
      for token in list(prev['args'][1:])+list(a[1:]):
       if token=='all':continue
       defs0=analyzer.defs.get(token,[])
       if not defs0 or token.startswith('!'):supported=False;break
       typ=defs0[0]['args'][1];vals=[v for z in defs0 for v in z['args'][2:]]
       if not vals:supported=False;break
       try:
        if typ in ('src','dst'):req.setdefault(typ,str(ipaddress.ip_network(vals[0],strict=False).network_address))
        elif typ=='port':req.setdefault('port',int(vals[0].split('-')[0]))
        elif typ=='method':req.setdefault('method',vals[0])
        elif typ=='dstdomain':req.setdefault('host',vals[0].lstrip('.'))
        else:supported=False;break
       except ValueError:supported=False;break
      if supported and all(analyzer.match(t,req) is True for t in a[1:]) and all(analyzer.match(t,req) is True for t in prev['args'][1:]):
       trace=analyzer.evaluate(req)
       if trace['decision']=='ALLOW':
        bad.append(d);witnesses.append({'request':req,'allow':evidence(prev),'later_deny':evidence(d),'decision':trace['decision']});break
   seen.setdefault(key,a[0]);terminal=terminal or a[1:]==['all'];earlier.append(d)
  return local(ir,False,'PARTIAL_ACL_WITNESS',bad or rules,witnesses=witnesses) if bad else res('UNKNOWN',partition_reason,rules,witnesses=witnesses)
 if k in ('SQ-17','SQ-18'):
  rows=[d for d in ds if d['name'] in ('tls_outgoing_options','sslproxy_cert_error','cache_peer')]
  if k=='SQ-17':
   bad=[d for d in rows if any('DONT_VERIFY_PEER' in a or 'DONT_VERIFY_DOMAIN' in a for a in d['args']) or (d['name']=='sslproxy_cert_error' and d['args'][:1]==['allow'])]
   return local(ir,not bad,'EXPLICIT_TLS_BYPASS_INDICATORS_ONLY',bad or rows)
  rows=[d for d in rows if d['name']=='tls_outgoing_options']; mins=[a.split('=',1)[1] for d in rows for a in d['args'] if a.startswith('min-version=')]
  if not mins:
   if complete(ir) and ir.get('kind')=='synthetic' and not rows:return res('FAIL','LAB_SQUID_5_9_CONFIGURED_DEFAULT_MIN_TLS_1_0',reference='https://www.squid-cache.org/Doc/config/tls_outgoing_options/',assumption='synthetic lab profile Squid 5.9; not negotiated TLS')
   return res('UNKNOWN','TLS_MIN_VERSION_NOT_EXPLICIT_VERSION_REQUIRED',rows)
  return local(ir,all(a in ('1.2','1.3') for a in mins),'EXPLICIT_MIN_TLS_VERSION_POLICY',rows)
 if k=='SQ-20':
  rows=[d for d in ds if d['name']=='forwarded_for'];return local(ir,bool(rows and rows[-1]['args']==['delete']),'LAB_REMOVE_X_FORWARDED_FOR_POLICY',rows)
 if k in ('SQ-03','SQ-09'):
  typ='src' if k=='SQ-03' else 'proxy_auth'; names={d['args'][0] for d in acl if d['args'][1]==typ}
  allows=[d for d in rules if d['args'] and d['args'][0]=='allow']; bad=[d for d in allows if not names.intersection(d['args'][1:])]
  # This is an explicit guard presence policy, not a proof of allowed networks or actual authentication.
  if not allows:return res('N/A' if complete(ir) else 'UNKNOWN','NO_EXPLICIT_ALLOW_RULES',rules)
  return local(ir,not bad,'POSITIVE_ACL_GUARD_ON_EACH_EXPLICIT_ALLOW',bad or allows,acl_type=typ)
 if k in ('SQ-15','SQ-16'):
  targets=POL['squid']['sensitive_domains' if k=='SQ-15' else 'local_destinations'];typ='dstdomain' if k=='SQ-15' else 'dst'
  # Require exact explicit early deny guard for every configured policy target.
  first=next((i for i,d in enumerate(rules) if d['args'][:1]==['allow']),len(rules)); denied=set();ev=[]
  for d in rules[:first]:
   if len(d['args'])!=2 or d['args'][0]!='deny':continue
   for a in acl:
    if a['args'][:2]==[d['args'][1],typ]:denied.update(a['args'][2:]);ev.extend([d,a])
  return local(ir,set(targets)<=denied,'EXACT_EXPLICIT_DESTINATION_DENY_POLICY',ev or rules,missing_targets=sorted(set(targets)-denied))
 if k=='SQ-19':
  rows=[d for d in ds if d['name']=='connect_timeout'];
  if not rows:
   if complete(ir) and ir.get('kind')=='synthetic':return res('PASS' if POL['squid']['connect_timeout_max_s']>=60 else 'FAIL','LAB_SQUID_5_9_DOCUMENTED_CONNECT_TIMEOUT_DEFAULT',default_seconds=60,reference='https://www.squid-cache.org/Doc/config/connect_timeout/',assumption='synthetic lab profile Squid 5.9')
   return res('UNKNOWN','CONNECT_TIMEOUT_DEFAULT_VERSION_REQUIRED')
  a=rows[-1]['args'];units={'second':1,'seconds':1,'minute':60,'minutes':60,'hour':3600,'hours':3600}
  if len(a)!=2 or not a[0].isdigit() or a[1] not in units:return res('UNKNOWN','UNSUPPORTED_DURATION',rows)
  return local(ir,0<int(a[0])*units[a[1]]<=POL['squid']['connect_timeout_max_s'],'EXPLICIT_CONNECT_TIMEOUT_POLICY',rows)
 if k=='SQ-11':
  # Built-in ACLs vary by version. Only unresolved names are flagged for verification.
  builtin={'all','manager','localhost','to_localhost','to_linklocal','CONNECT'}
  missing=sorted({a.lstrip('!') for d in rules for a in d['args'][1:]}-defs-builtin)
  return res('UNKNOWN' if missing else 'PASS' if complete(ir) else 'UNKNOWN','UNRESOLVED_NAMES_REQUIRE_VERSION_CHECK' if missing else 'HTTP_ACCESS_REFERENCES_RESOLVED',rules,unresolved_names=missing)
 if k in ('SQ-06','SQ-07','SQ-08'):
  ports=set(POL['squid']['allowed_ports']); con=set(POL['squid']['connect_ports'])
  def portset(name):
   rows=[d for d in acl if d['args'][0]==name]; out=set()
   if not rows or any(d['args'][1]!='port' for d in rows):return None
   for d in rows:
    for a in d['args'][2:]:
     m=re.fullmatch(r'(\d+)(?:-(\d+))?',a)
     if not m:return None
     lo,hi=int(m[1]),int(m[2] or m[1]);
     if not 1<=lo<=hi<=65535:return None
     out.update(range(lo,hi+1))
   return out
  # Recognize only unconditional early guards, independent of ACL names.
  guards=[]; first_allow=next((i for i,d in enumerate(rules) if d['args'] and d['args'][0]=='allow'),len(rules))
  for d in rules[:first_allow]:
   a=d['args'];
   if len(a)==2 and a[0]=='deny' and a[1].startswith('!'):
    p=portset(a[1][1:]);
    if k=='SQ-06' and p is not None and p<=ports:guards.append(d)
   if len(a)==3 and a[0]=='deny':
    for x,y in [(a[1],a[2]),(a[2],a[1])]:
     methods=[z for z in acl if z['args'][0]==x]
     if methods and all(z['args'][1]=='method' for z in methods) and 'CONNECT' in {t for z in methods for t in z['args'][2:]} and y.startswith('!'):
      p=portset(y[1:]);
      if p is not None and p<=con and k in ('SQ-07','SQ-08'):guards.append(d)
  return local(ir,bool(guards),'EARLY_EXPLICIT_PORT_GUARD_POLICY',guards+acl,policy=POL['squid'])
 if k=='SQ-13':
  rows=[d for d in ds if d['name'] in ('http_port','https_port')];
  if not rows:return res('UNKNOWN','LISTENER_NOT_ESTABLISHED')
  return local(ir,all(d['args'] and d['args'][0].startswith(('127.0.0.1:','[::1]:')) for d in rows),'LAB_LOOPBACK_BIND_POLICY',rows)
 if k=='SQ-14':
  hits=[d for d in rules if d['args']==['deny','manager']]; before=next((i for i,d in enumerate(rules) if d['args'] and d['args'][0]=='allow'),len(rules));return local(ir,any(d in rules[:before] for d in hits),'EXPLICIT_EARLY_MANAGER_DENY_POLICY',hits or rules)
 raise KeyError(k)

def nginx(ir,k,m):
 ctxs=[c for c in m.contexts if c and m.labels[c][-1].split(' ',1)[0] in ('server','location')]; servers=[c for c in ctxs if m.labels[c][-1].split(' ',1)[0]=='server']; full=complete(ir) and not m.fragment_contexts
 if k in ('2.4.3','2.4.4','2.5.1','3.2','3.3','4.1.2','5.2.3','EXT-02'):
  return L.nginx(ir,k,m)
 if not ctxs:return res('UNKNOWN','NO_COMPLETE_HTTP_SERVICE_CONTEXT')
 checks=[]
 def add(c,name,fn):
  v=m.resolve(c,name); ok=None
  if v['status'] in ('EXPLICIT','INHERITED','DEFAULT') or (full and v['status']=='UNSPECIFIED' and name in ('proxy_ssl_certificate','proxy_ssl_certificate_key','proxy_ssl_trusted_certificate','auth_basic_user_file')):
   try:ok=fn(v['values'])
   except (IndexError,ValueError,TypeError):pass
  checks.append({'context':m.labels[c],'parameter':name,'status':'UNKNOWN' if ok is None else 'PASS' if ok else 'FAIL','resolution':v})
 def direct(c,name,ok,ds):checks.append({'context':m.labels[c],'parameter':name,'status':('PASS' if ok else 'FAIL') if full and ok is not None else 'UNKNOWN','resolution':{'evidence':[evidence(d) for d in ds],'reason':'EXPLICIT_PATTERN'}})
 def is_tls(c):return any(d['name']=='listen' and set(d['args'])&{'ssl','quic'} for d in m.by[c])
 def is_proxy(c):return any(d['name']=='proxy_pass' for d in m.by[c])
 def exact(v,x):return v==[[x]]
 def header(v,name,value):
  matches=[a for a in v if a and a[0].lower()==name.lower()]
  return len(matches)==1 and len(matches[0])>=2 and matches[0][1] in value
 if k=='2.1.1':
  rows=[d for d in ir['directives'] if d['name']=='load_module'];return local(ir,all(d['args'] and d['args'][0] in POL['nginx']['allowed_dynamic_modules'] for d in rows),'LAB_DYNAMIC_MODULE_ALLOWLIST_ONLY',rows)
 if k=='2.4.2':
  # Disjoint literal address/port bindings. Wildcard/specific overlaps and dual-stack
  # sockets are not guessed. TLS criterion is configuration-only, not handshake proof.
  groups={}; ambiguous=False
  for c in sorted(servers):
   rows=[d for d in m.by[c] if d['name']=='listen']
   for d in rows or [None]:
    args=d['args'] if d else [str(POL['nginx']['implicit_listener_port'])];address=args[0] if args else ''
    if 'quic' in args or any(x.startswith('ipv6only=') for x in args):ambiguous=True;continue
    if address.isdigit():host='0.0.0.0';port=int(address)
    else:
     ma=re.fullmatch(r'(\[[^\]]+\]|[^:]+):(\d+)',address)
     if not ma:ambiguous=True;continue
     host=ma[1].strip('[]');port=int(ma[2]);host='0.0.0.0' if host=='*' else host
     try:host=str(ipaddress.ip_address(host))
     except ValueError:ambiguous=True;continue
    if not 1<=port<=65535:ambiguous=True;continue
    groups.setdefault((host,port),[]).append((c,d,'default_server' in args or 'default' in args,'ssl' in args))
  for (host,port),entries in groups.items():
   # Reject inference where an address-specific listener shares a wildcard socket.
   overlap=any(p==port and h!=host and (ipaddress.ip_address(h).is_unspecified or ipaddress.ip_address(host).is_unspecified) and ipaddress.ip_address(h).version==ipaddress.ip_address(host).version for h,p in groups)
   explicit=[x for x in entries if x[2]];c,d,_,_= (explicit or entries)[0];rows=m.by[c];returns=[z for z in rows if z['name']=='return'];tls=any(x[3] for x in entries)
   complicated=any(z['name'] in ('if','rewrite','error_page') for z in rows)
   reject=bool(len(returns)==1 and returns[0]['args'] and re.fullmatch(r'4\d\d',returns[0]['args'][0]))
   handshake=m.resolve(c,'ssl_reject_handshake');hs=handshake['values']==[['on']] if handshake['status'] in ('EXPLICIT','INHERITED','DEFAULT') else None
   app=any(is_proxy(x) for x in ctxs if x[:len(c)]==c) or bool(returns)
   ok=None
   if not (ambiguous or overlap or len(explicit)>1 or complicated):
    if tls and hs is False:ok=False
    elif tls and hs is None:ok=None
    elif reject:ok=True
    elif app:ok=False
   direct(c,'default_listener_rejection_'+host+'_'+str(port),ok,([d] if d else [])+returns)
   checks[-1]['resolution']['evidence']+=handshake.get('evidence',[]) if tls else []
  if not checks:return res('UNKNOWN','UNSUPPORTED_LISTENER_BINDINGS')
 elif k in ('2.5.3','EXT-04'):
  patterns=POL['nginx']['hidden_location_patterns' if k=='2.5.3' else 'sensitive_location_patterns']
  for c in servers:
   rows=[];hits=set()
   for x in ctxs:
    if x[:-1]!=c:continue
    block=ir['directives'][x[-1]]
    if block['name']!='location':continue
    pat=' '.join(block['args']); guards=[d for d in m.by[x] if d['name']=='deny' and d['args']==['all'] or d['name']=='return' and d['args'] and d['args'][0] in ('403','404','444')]
    if pat in patterns and guards:hits.add(pat);rows.extend([block]+guards)
   direct(c,'exact_deny_location_pattern',set(patterns)<=hits,rows)
 elif k=='3.1':
  formats={d['args'][0]:' '.join(d['args'][1:]) for d in ir['directives'] if d['name']=='log_format' and d['args']}
  for c in ctxs:
   def detailed(v):
    if not v:return False
    for a in v:
     if not a or a[0]=='off':continue
     f=formats.get(a[1] if len(a)>1 else 'combined','')
     if all(re.search(r'\$'+x+r'\b',f) for x in POL['nginx']['log_fields']):return True
    return False
   add(c,'access_log',detailed)
 elif k=='4.1.5':
  if any(is_tls(c) for c in servers) or any(d['name']=='proxy_pass' and d['args'] and d['args'][0].startswith('https://') for d in ir['directives']):return res('UNKNOWN','CIPHER_EXPANSION_AND_TLS_LIBRARY_REQUIRED')
  return res('N/A' if full else 'UNKNOWN','NO_OBSERVED_TLS_SCOPE')
 elif k=='4.1.4':
  # CIS v3.1.0 uses TLS 1.3 exclusively as the static cipher baseline.
  for c in servers:
   if is_tls(c):add(c,'ssl_protocols',lambda v:exact(v,'TLSv1.3'))
  for c in ctxs:
   for d in m.by[c]:
    if d['name']!='proxy_pass' or not d['args']:continue
    if d['args'][0].startswith('https://'):add(c,'proxy_ssl_protocols',lambda v:exact(v,'TLSv1.3'))
    elif not d['args'][0].startswith('http://'):direct(c,'dynamic_backend_scheme',None,[d])
 elif k=='4.1.10':
  for c in ctxs:
   for d in m.by[c]:
    if d['name']!='proxy_pass' or not d['args']:continue
    if d['args'][0].startswith('https://'):
     add(c,'proxy_ssl_verify',lambda v:exact(v,'on'))
     add(c,'proxy_ssl_trusted_certificate',lambda v:bool(v and v[0]))
    elif not d['args'][0].startswith('http://'):direct(c,'dynamic_backend_scheme',None,[d])
 elif k=='5.1.1':
  for c in ctxs:
   if is_proxy(c):
    v=m.resolve(c,'allow|deny');ev=v['evidence'];ok=None
    if v['status'] in ('EXPLICIT','INHERITED','DEFAULT'):
     ok=bool(ev and ev[-1]['name']=='deny' and ev[-1]['args']==['all'] and any(d['name']=='allow' and d['args']!=['all'] for d in ev[:-1]) and not any(d['name']=='allow' and d['args']==['all'] for d in ev))
    checks.append({'context':m.labels[c],'parameter':'allow|deny','status':'UNKNOWN' if ok is None else 'PASS' if ok else 'FAIL','resolution':v})
 elif k=='5.1.2':
  for c in ctxs:
   if not is_proxy(c):continue
   blocks=[d for d in m.by[c] if d['name']=='limit_except' and d['is_block']]; rows=[]
   for b in blocks:
    idx=next(i for i,d in enumerate(ir['directives']) if d is b);children=m.by[c+(idx,)];
    if set(b['args'])<=set(POL['nginx']['allowed_methods']) and any(d['name']=='deny' and d['args']==['all'] for d in children):rows.append(b)
   # Absence is a failure of the explicit method-guard policy, not proof of backend acceptance.
   def unresolved_include(d):
    return d['name']=='include' and any(not any(i.get('source')==d['source'] and i.get('line')==d['line'] and i.get('pattern')==a and i.get('resolved') and not i.get('error') and i.get('method')!='reference_fallback_not_original' for i in ir.get('includes',[])) for a in d['args'])
   alt=any(d['name'] in ('if','rewrite','auth_request','return') or unresolved_include(d) for d in m.by[c])
   ancestor_alt=any(d['name'] in ('if','rewrite','auth_request','return') or unresolved_include(d) for i in range(1,len(c)) for d in m.by[c[:i]])
   safe=bool(rows) and all(not any(d['name'] in ('allow','satisfy','if','auth_basic') for d in m.by[c+(next(i for i,z in enumerate(ir['directives']) if z is b),)]) for b in rows)
   simple_block=len(blocks)==1 and not any(d['name'] in ('allow','satisfy','if','auth_basic','auth_request') for d in m.by[c+(next(i for i,z in enumerate(ir['directives']) if z is blocks[0]),)])
   excessive=bool(simple_block and set(blocks[0]['args'])-set(POL['nginx']['allowed_methods']))
   direct(c,'explicit_limit_except_pattern',True if safe and len(blocks)==1 and not alt and not ancestor_alt else False if excessive and not alt and not ancestor_alt else None if blocks or alt or ancestor_alt else False,rows or blocks)
 elif k=='EXT-03':
  for c in ctxs:
   block=ir['directives'][c[-1]]
   if block['name']=='location' and any(x in block['args'] for x in POL['nginx']['admin_locations']):
    add(c,'auth_basic',lambda v:bool(v and v!=[['off']]))
    add(c,'auth_basic_user_file',lambda v:bool(v and v[0]))
 elif k=='EXT-06':
  for c in ctxs:
   for n in ('server_tokens','autoindex','proxy_ssl_verify'):
    v=m.resolve(c,n);parent=c[:-1]
    if parent not in m.contexts:continue
    pv=m.resolve(parent,n);bad={'server_tokens':('off','on'),'autoindex':('off','on'),'proxy_ssl_verify':('on','off')}[n]
    if v['status'] in ('EXPLICIT','INHERITED','DEFAULT') and pv['status'] in ('EXPLICIT','INHERITED','DEFAULT'):
     direct(c,n,not (pv['values']==[[bad[0]]] and v['values']==[[bad[1]]]),[])
    else:direct(c,n,None,[])
 elif k=='2.4.1':
  for c in servers:
   rows=[d for d in m.by[c] if d['name']=='listen']; vals=[]
   for d in rows:
    a=d['args'][0] if d['args'] else ''; p=a.rsplit(':',1)[-1]; vals.append(int(p) in POL['nginx']['ports'] if p.isdigit() else None)
   if not rows:vals=[POL['nginx']['implicit_listener_port'] in POL['nginx']['ports']]
   direct(c,'listen',all(vals) if vals and None not in vals else None,rows)
 elif k=='2.5.4':
  for c in ctxs:
   if is_proxy(c):
    add(c,'proxy_hide_header',lambda v:any(a and a[0].lower()=='x-powered-by' for a in v))
    add(c,'proxy_pass_header',lambda v:not any(a and a[0].lower() in ('server','x-powered-by') for a in v))
 elif k=='3.4':
  for c in ctxs:
   if is_proxy(c):add(c,'proxy_set_header',lambda v:header(v,'X-Real-IP',['$remote_addr']) and header(v,'X-Forwarded-For',['$remote_addr','$proxy_add_x_forwarded_for']))
 elif k=='4.1.1':
  for c in servers:
   listeners=[d for d in m.by[c] if d['name']=='listen']; clear=not listeners or any(not set(d['args'])&{'ssl','quic'} for d in listeners)
   if clear:
    rows=[d for d in m.by[c] if d['name'] in ('return','rewrite')]; good=any(d['name']=='return' and len(d['args'])>=2 and d['args'][0] in ('301','302','307','308') and d['args'][1].startswith('https://') for d in rows)
    # Positive pattern only, no assumption on rewrite/conditional routing.
    direct(c,'server_redirect',True if good and len(rows)==1 else False if not rows and any(is_proxy(x) for x in ctxs if x[:len(c)]==c) else None,rows)
 elif k in ('4.1.7','4.1.8','4.1.11','EXT-05'):
  for c in (ctxs if k in ('EXT-05','4.1.8') else servers):
   if k!='EXT-05' and not any(is_tls(z) for z in servers if c[:len(z)]==z):continue
   if k=='4.1.7':add(c,'ssl_stapling',lambda v:exact(v,'on'))
   if k=='4.1.11':add(c,'ssl_session_tickets',lambda v:exact(v,'on'))
   if k=='4.1.8':add(c,'add_header',lambda v:any(len(a)>=2 and a[0].lower()=='strict-transport-security' and re.search(r'max-age\s*=\s*[1-9]\d*',a[1],re.I) for a in v))
   if k=='EXT-05':add(c,'add_header',lambda v:header(v,'X-Content-Type-Options',['nosniff']))
 elif k=='4.1.9':
  for c in ctxs:
   if any(d['name']=='proxy_pass' and d['args'] and d['args'][0].startswith('https://') for d in m.by[c]):
    for n in ('proxy_ssl_certificate','proxy_ssl_certificate_key'):add(c,n,lambda v:bool(v and v[0]))
 elif k=='5.2.1':
  for c in ctxs:
   for n in ('client_header_timeout','client_body_timeout','send_timeout'):
    add(c,n,lambda v:None if L.secs(v[0][0]) is None else 0<L.secs(v[0][0])<=POL['nginx']['client_timeout_max_s'])
 elif k=='5.2.2':
  def size(v):
   a=re.fullmatch(r'(\d+)([kKmMgG]?)',v[0][0]);return None if not a else 0<int(a[1])*{'':1,'k':1024,'m':1048576,'g':1073741824}[a[2].lower()]<=POL['nginx']['body_max_bytes']
  for c in ctxs:add(c,'client_max_body_size',size)
 elif k in ('5.2.4','5.2.5'):
  n='limit_conn' if k=='5.2.4' else 'limit_req'; zone=n+'_zone'; ipzones=set()
  for d in ir['directives']:
   if d['name']==zone and d['args'] and d['args'][0] in ('$binary_remote_addr','$remote_addr'):
    ipzones.update(x[5:].split(':')[0] for x in d['args'] if x.startswith('zone='))
  for c in ctxs:
   if is_proxy(c):
    add(c,n,lambda v:any(a and ((a[0] if n=='limit_conn' else next((x[5:] for x in a if x.startswith('zone=')),'')) in ipzones) for a in v))
    add(c,n+'_dry_run',lambda v:exact(v,'off'))
 elif k=='EXT-01':
  for c in servers:
   rows=m.by[c]; redirect=any(d['name']=='return' and len(d['args'])>=2 and d['args'][0] in ('301','302','307','308') and d['args'][1].startswith('https://') for d in rows)
   if redirect and not is_tls(c):continue
   direct(c,'https_listener',is_tls(c),[d for d in rows if d['name']=='listen'])
 else:raise KeyError(k)
 if not checks:return res('N/A' if full else 'UNKNOWN','NO_OBSERVED_APPLICABLE_SCOPE')
 statuses={x['status'] for x in checks};return L.result('FAIL' if 'FAIL' in statuses else 'UNKNOWN' if 'UNKNOWN' in statuses else 'PASS','NARROW_STATIC_SUBCHECK',[e for x in checks for e in x['resolution'].get('evidence',[])],contexts=checks)

def audit(ir):
 vendor=ir['device']['vendor'];m=NginxEffective(ir) if vendor=='nginx' else None;out=[]
 for r in CAT:
  if r['vendor']!=vendor:continue
  k=r['id']; mode='MANUAL' if k in MANUAL else 'NOT_IMPLEMENTED' if k in ADV_MANUAL else 'STATIC_SUBCHECK'
  if mode!='STATIC_SUBCHECK':x=res(mode,'EXTERNAL_EVIDENCE_REQUIRED' if k in MANUAL else 'SEMANTIC_EVALUATOR_NOT_IMPLEMENTED',review=REVIEW.get(k,r['title']))
  else:x=squid(ir,k) if vendor=='squid' else nginx(ir,k,m)
  out.append({**r,'implementation':mode,**x,'full_cis_compliance':'NOT_ASSESSED' if 'official_status' in r else None,'scope':'static subcheck only' if mode=='STATIC_SUBCHECK' else 'review required','verification_remaining':REVIEW.get(k,'Vérifier la portée, les exceptions, la configuration chargée et les effets réels.'), 'policy_name':POL['name'],'recommendation':'Vérifier et appliquer le critère documenté : '+r['title']})
 return out

def main():
 p=argparse.ArgumentParser();p.add_argument('--root',type=Path,default=Path.cwd());p.add_argument('--ir-dir',default='output/ir_validation');a=p.parse_args();base=a.root/a.ir_dir;out=a.root/'output/audit_validated';counts=Counter();by=Counter();unknown=Counter();n=0
 for f in sorted(base.rglob('*.json')):
  ir=json.loads(f.read_text());rr=audit(ir);n+=1;counts.update(x['status'] for x in rr);by.update((x['id'],x['status']) for x in rr);unknown.update((x['id'],r) for x in rr if x['status']=='UNKNOWN' for r in ({c['resolution'].get('reason',x['reason']) for c in x.get('contexts',[]) if c['status']=='UNKNOWN'} or {x['reason']}));dest=out/f.relative_to(base);dest.parent.mkdir(parents=True,exist_ok=True);dest.write_text(json.dumps({'source':ir['source'],'results':rr},ensure_ascii=False,indent=2))
 if not n:raise SystemExit('No IR V5 found')
 report={'processed':n,'catalog':len(CAT),'static_subchecks':len(CAT)-len(MANUAL|set(ADV_MANUAL)),'manual':len(MANUAL),'not_implemented':len(ADV_MANUAL),'counts':dict(counts),'by_rule':{r['id']:{s:v for (k,s),v in by.items() if k==r['id']} for r in CAT},'unknown_reason_occurrences':sum(unknown.values()),'unknown_reasons_are_multi_label':True,'unknown_reasons':[{'id':k,'reason':r,'count':v} for (k,r),v in unknown.items()]};(out/'report.json').write_text(json.dumps(report,indent=2));print(json.dumps({k:v for k,v in report.items() if k not in ('by_rule','unknown_reasons')},indent=2))
if __name__=='__main__':main()
