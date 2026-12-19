#!/usr/bin/env python3
"""6NLG final V3 consolidation. One entry point; reuses validated V5 and prior engine.
No configuration modifications, network scans, service starts or shell execution.
Run from project root: python3 6NLG_PROXY_AUDIT_FINAL_V3.py
"""
import argparse, collections, copy, hashlib, ipaddress, itertools, json, math, re, sys, subprocess, shutil
from pathlib import Path
from urllib.parse import urlsplit
from fractions import Fraction
from functools import lru_cache

ROOT=Path.cwd()
CRYPTO_ENV={}
CRYPTO_EXEC=False
for d in ('proxy_crypto_patch','proxy_audit_validation'):
    sys.path.insert(0,str(ROOT/d))
try:
    import audit as base
    import benchmark as oldbench
    import crypto_check
    from foundations import SquidACL, NginxEffective, complete, evidence, all3
    from parse_normalize_proxy_v3 import squid, nginx, flatten, GROUPS
    from normalize_proxy_v5 import enrich
except ImportError as e:
    raise SystemExit('Exécuter depuis 6NLG_PROXY avec proxy_audit_validation et proxy_crypto_patch installés: '+str(e))
OLD_SQ,OLD_NG=base.squid,base.nginx
POL=copy.deepcopy(base.POL)
POL['name']='6NLG FINAL V3.1 — profil laboratoire, à approuver pour la production'
POL['squid'].update(approved_client_networks=['10.0.0.0/8','172.16.0.0/12','192.168.0.0/16','192.0.2.0/24','198.51.100.0/24','2001:db8::/32'],approved_bind_addresses=['127.0.0.1','::1'],require_authentication=True)
POL['nginx'].update(approved_bind_networks=['0.0.0.0/0','::/0'],approved_client_networks=['10.0.0.0/8','172.16.0.0/12','192.168.0.0/16','192.0.2.0/24','198.51.100.0/24','2001:db8::/32'],max_connections_per_ip=20,max_requests_per_second=10,max_burst=20,rate_limit_paths=['/'],connection_limit_paths=['/'],hsts_min_age=31536000,backend_identity_map={})
# Explicit criteria; / denotes all proxy endpoints in this LAB policy, not universal CIS.
R=base.res
STATIC_SQ={'SQ-01','SQ-03','SQ-06','SQ-07','SQ-08','SQ-09','SQ-14','SQ-15','SQ-16'}
CHANGED_NG={'2.4.1','2.5.3','4.1.8','4.1.10','5.1.1','5.2.4','5.2.5','EXT-03','EXT-04','4.1.5'}

def dump(path,data):
    path.parent.mkdir(parents=True,exist_ok=True); tmp=path.with_suffix(path.suffix+'.tmp');tmp.write_text(json.dumps(data,ensure_ascii=False,indent=2)+'\n');tmp.replace(path)

def ip_in(ip, nets):
    return _ip_in(ip,tuple(nets))
@lru_cache(maxsize=65536)
def _ip_in(ip,nets):
    a=ipaddress.ip_address(ip);return any(a.version==n.version and a in n for n in map(lambda x:ipaddress.ip_network(x,strict=False),nets))

def ip_axes(tokens):
    ranges=[]
    for s in tokens:
        if '-' in s: lo,hi=map(ipaddress.ip_address,s.split('-',1))
        else:
            n=ipaddress.ip_network(s,strict=False);lo,hi=n.network_address,n.broadcast_address
        if lo.version!=hi.version or int(lo)>int(hi):raise ValueError(s)
        ranges.append((lo,hi))
    out=[]
    for version,bits,cls in [(4,32,ipaddress.IPv4Address),(6,128,ipaddress.IPv6Address)]:
        cuts={0,2**bits}
        for lo,hi in ranges:
            if lo.version==version:cuts.update((int(lo),int(hi)+1))
        out.extend(str(cls(x)) for x in sorted(cuts)[:-1])
    return out

def port_axes(tokens):
    cuts={1,65536}
    for t in tokens:
        m=re.fullmatch(r'(\d+)(?:-(\d+))?',str(t))
        if not m:raise ValueError(t)
        a,b=int(m[1]),int(m[2] or m[1])
        if not 1<=a<=b<=65535:raise ValueError(t)
        cuts.update((a,b+1))
    return sorted(cuts)[:-1]

def domain_axes(tokens):
    domains={t.lower().strip('.') for t in tokens}
    if any(not re.fullmatch(r'[a-z0-9_-]+(?:\.[a-z0-9_-]+)*',d) for d in domains):raise ValueError('domain')
    fresh=next('labother'+str(i) for i in itertools.count() if all('labother'+str(i) not in d.split('.') for d in domains))
    return sorted(domains|{fresh+'.'+d for d in domains}|{fresh+'.example'})

class Abstract(SquidACL):
    def match(self,name,req):
        neg=name.startswith('!');key=name[1:] if neg else name;defs=self.defs.get(key,[])
        if not defs and key in ('manager','CONNECT','localhost','to_localhost','to_linklocal'):
            v={'manager':lambda:req.get('manager'),'CONNECT':lambda:req.get('method')=='CONNECT','localhost':lambda:ip_in(req['src'],['127.0.0.0/8','::1/128']),'to_localhost':lambda:ip_in(req['dst'],['127.0.0.0/8','::1/128']),'to_linklocal':lambda:ip_in(req['dst'],['169.254.0.0/16','fe80::/10'])}[key]()
            return not v if neg and v is not None else v
        if defs and all(d['args'][1:] == ['proxy_auth','REQUIRED'] for d in defs):
            v=req['authenticated'];return not v if neg else v
        return super().match(name,req)

# Exact finite partition for supported pure predicates. Unsupported predicates are
# nondeterministic; a witness is accepted only if all possible decisions agree.
def acl_space(ir,limit=100000):
    a=Abstract(ir); vals=collections.defaultdict(set);unknown=set();p=POL['squid']
    vals['src'].update(p['approved_client_networks']+['127.0.0.0/8','::1/128']);vals['dst'].update(p['local_destinations']+['127.0.0.0/8','::1/128','169.254.0.0/16','fe80::/10']);vals['port'].update(map(str,p['allowed_ports']+p['connect_ports']));vals['method'].add('CONNECT');vals['dstdomain'].update(p['sensitive_domains'])
    for r in a.rules:
        if len(r['args'])<2 or r['args'][0] not in ('allow','deny'):return None,'INVALID_HTTP_ACCESS'
        for t in r['args'][1:]:
            k=t.lstrip('!'); ds=a.defs.get(k,[])
            if not ds:
                if k not in ('all','manager','CONNECT','localhost','to_localhost','to_linklocal'):unknown.add(k)
                continue
            ty={d['args'][1] for d in ds};tokens=[x for d in ds for x in d['args'][2:]]
            if ty=={'proxy_auth'} and tokens and all(x=='REQUIRED' for x in tokens):continue
            if len(ty)!=1 or not ty<={'src','dst','port','method','dstdomain'} or not tokens or any(x.startswith(('-','/')) for x in tokens):unknown.add(k);continue
            typ=next(iter(ty))
            try:
                if typ in ('src','dst'):ip_axes(tokens)
                elif typ=='port':port_axes(tokens)
                elif typ=='dstdomain':domain_axes(tokens)
            except ValueError:unknown.add(k);continue
            vals[typ].update(tokens)
    try:
        axes={'src':ip_axes(vals['src']),'dst':ip_axes(vals['dst']),'port':port_axes(vals['port']),'method':sorted(vals['method'])+[next('OTHER'+str(i) for i in itertools.count() if 'OTHER'+str(i) not in vals['method'])],'host':domain_axes(vals['dstdomain']),'authenticated':[False,True],'manager':[False,True]}
    except ValueError:return None,'UNSUPPORTED_POLICY_OR_PREDICATE'
    n=math.prod(map(len,axes.values()))
    if n>limit:return None,'ACL_PARTITION_BUDGET_EXCEEDED:'+str(n)
    match_cache={}
    evmap={id(d):evidence(d) for d in a.rules}
    def match_token(t,req):
        if t.lstrip('!') in unknown:return None
        key=t.lstrip('!'); defs=a.defs.get(key,[]); typ=defs[0]['args'][1] if defs else key
        ax={'src':'src','dst':'dst','port':'port','method':'method','dstdomain':'host','proxy_auth':'authenticated','manager':'manager','CONNECT':'method','localhost':'src','to_localhost':'dst','to_linklocal':'dst'}.get(typ)
        ck=(t,req.get(ax))
        if ck not in match_cache:match_cache[ck]=a.match(t,req)
        return match_cache[ck]
    def decisions(req):
        possible=set(); trace=[];last=None
        for d in a.rules:
            last=d['args'][0];match=all3(match_token(t,req) for t in d['args'][1:]);
            if match is not False:possible.add(last.upper());trace.append(evmap[id(d)])
            if match is True:return possible,trace
        possible.add('ALLOW' if last=='deny' else 'DENY');return possible,trace
    return (axes,decisions,sorted(unknown)),None

def domain_match(host,pattern):
    p=pattern.lower().rstrip('.');return host==p.lstrip('.') or (p.startswith('.') and host.endswith(p))

ACL_CACHE={}
def acl_results(ir):
    if id(ir) in ACL_CACHE:return ACL_CACHE[id(ir)]
    p=POL['squid'];rules=[d for d in ir['directives'] if d['name']=='http_access'];
    if not complete(ir):return {k:R('UNKNOWN','INCOMPLETE_ACL_CONTEXT',rules,local_observation='ordered rules visible; final decision not established') for k in STATIC_SQ}
    space,err=acl_space(ir)
    out={}
    if err:
        return {k:R('UNKNOWN',err,rules) for k in STATIC_SQ}
    axes,decide,unsupported=space
    # SQ-01: unauthenticated outside approved network. SQ-03: any allowed outside.
    predicates={
      'SQ-01':lambda q:not q['authenticated'] and not ip_in(q['src'],p['approved_client_networks']),
      'SQ-03':lambda q:not ip_in(q['src'],p['approved_client_networks']),
      'SQ-06':lambda q:q['port'] not in p['allowed_ports'],
      'SQ-07':lambda q:q['method']=='CONNECT' and q['port'] not in p['connect_ports'],
      'SQ-08':lambda q:q['method']=='CONNECT' and q['port'] not in p['connect_ports'],
      'SQ-09':lambda q:not q['authenticated'],
      'SQ-14':lambda q:q['manager'],
      'SQ-15':lambda q:any(domain_match(q['host'],d) for d in p['sensitive_domains']),
      'SQ-16':lambda q:ip_in(q['dst'],p['local_destinations'])}
    # SQ-01/SQ-03 use explicit approved networks; SQ-07/SQ-08 same effective policy but distinct catalog purposes.
    fail={}; maybe=set(); any_allow=False;n=0
    for combo in itertools.product(*axes.values()):
        q=dict(zip(axes,combo));poss,trace=decide(q);n+=1
        if 'ALLOW' not in poss:continue
        any_allow=True
        for k,fn in predicates.items():
            if k in fail or not fn(q):continue
            # Authentication and manager flags abstract runtime; no fabricated actual request.
            if poss=={'ALLOW'}:fail[k]={'abstract_request':q,'possible_decisions':sorted(poss),'trace':trace}
            else:maybe.add(k)
    for k in STATIC_SQ:
        s='FAIL' if k in fail else 'UNKNOWN' if k in maybe else 'PASS'
        if k=='SQ-09' and s=='PASS' and any_allow and p['require_authentication'] and not any(d['name']=='auth_param' and len(d['args'])>=3 and d['args'][1]=='program' and bool(d['args'][2]) for d in ir['directives']):
            s='FAIL'
        if k=='SQ-09' and not p['require_authentication']:s='N/A'
        if k in ('SQ-03','SQ-09') and not any_allow:s='N/A'
        if not complete(ir):s='UNKNOWN'
        out[k]=R(s,'EFFECTIVE_ORDERED_ACL_POLICY' if complete(ir) else 'INCOMPLETE_ACL_CONTEXT',rules+[d for d in ir['directives'] if k=='SQ-09' and d['name']=='auth_param'],partition_cells=n,unsupported_predicates=unsupported,abstract_witness=fail.get(k),local_observation='potential violation' if k in fail else None,semantic_scope='abstract request space, DNS/helper/runtime not simulated',authentication_helper_declared=any(d['name']=='auth_param' and len(d['args'])>=3 and d['args'][1]=='program' for d in ir['directives']) if k=='SQ-09' else None)
    ACL_CACHE[id(ir)]=out;return out

def squid_check(ir,k):
    if k in STATIC_SQ:return acl_results(ir)[k]
    if k=='SQ-13':
        rows=[d for d in ir['directives'] if d['name'] in ('http_port','https_port')]; vals=[]
        for d in rows:
            a=d['args'][0] if d['args'] else ''
            if a.isdigit():vals.append(False);continue
            m=re.fullmatch(r'(\[[^\]]+\]|[^:]+):\d+',a)
            if not m:vals.append(None);continue
            try:vals.append(str(ipaddress.ip_address(m[1].strip('[]'))) in POL['squid']['approved_bind_addresses'])
            except ValueError:vals.append(None)
        return R('UNKNOWN' if not complete(ir) or not vals or None in vals else 'PASS' if all(vals) else 'FAIL','APPROVED_BIND_ADDRESS_POLICY',rows,policy=POL['squid']['approved_bind_addresses'])
    if k=='SQ-17':
        x=OLD_SQ(ir,k);x['runtime_validation']='PENDING';x['semantic_scope']='TLS bypass indicators only, trust chain and helper state not proved';return x
    return OLD_SQ(ir,k)

KNOWN={'EXPLICIT','INHERITED','DEFAULT'}
def val(m,c,name):return m.resolve(c,name)
def check(m,c,name,fn,missing=False):
    v=val(m,c,name);ok=None
    if v['status'] in KNOWN or (missing and v['status']=='UNSPECIFIED'):
        try:ok=fn(v['values'])
        except (ValueError,TypeError,IndexError,KeyError):pass
    return {'context':m.labels[c],'parameter':name,'status':'PASS' if ok is True else 'FAIL' if ok is False else 'UNKNOWN','resolution':v}
def direct(m,c,name,ok,rows=(),**details):
    return {'context':m.labels[c],'context_id':list(c),'parameter':name,'status':'PASS' if ok is True else 'FAIL' if ok is False else 'UNKNOWN','resolution':{'evidence':[evidence(d) for d in rows],**details}}
def agg(ir,m,checks,reason):
    full=complete(ir) and not m.fragment_contexts and m.structure_ok
    if not checks:return R('N/A' if full else 'UNKNOWN','NO_APPLICABLE_SCOPE')
    statuses={c['status'] for c in checks};s='FAIL' if 'FAIL' in statuses else 'UNKNOWN' if 'UNKNOWN' in statuses else 'PASS'
    if not full:s='UNKNOWN'
    return base.L.result(s,reason,[e for c in checks for e in c['resolution'].get('evidence',[])],contexts=checks,runtime_validation='PENDING',local_only=not full)

def hsts(v):
    rows=[a for a in v if a and a[0].lower()=='strict-transport-security']
    if len(rows)!=1:return False
    a=rows[0]
    if len(a)<2 or '$' in a[1]:return None
    fields=[x.strip() for x in a[1].split(';') if x.strip()];ages=[re.fullmatch(r'max-age\s*=\s*(\d+)',x,re.I) for x in fields if x.lower().startswith('max-age')]
    return len(ages)==1 and ages[0] is not None and int(ages[0][1])>=POL['nginx']['hsts_min_age'] and sum(x.lower()=='includesubdomains' for x in fields)==1 and len(a)==3 and a[2]=='always'

def selected_location(ir,m,server,uri):
    """Flat exact/prefix/^~ + known safe regex subset. No arbitrary PCRE evaluation."""
    locs=[c for c in m.contexts if c[:-1]==server and ir['directives'][c[-1]]['name']=='location'];exact=[];pref=[];regex=[]
    if any(c[:len(server)]==server and len(c)>len(server)+1 for c in m.contexts):return None,'NESTED_LOCATIONS'
    for c in locs:
        args=ir['directives'][c[-1]]['args'];mod=args[0] if len(args)==2 else '';pat=args[-1] if args else ''
        if len(args) not in (1,2) or mod not in ('','=','^~','~','~*') or pat.startswith('@'):return None,'UNSUPPORTED_LOCATION'
        if mod=='=' and uri==pat:exact.append(c)
        elif mod in ('','^~') and uri.startswith(pat):pref.append((len(pat),mod,c))
        elif mod in ('~','~*'):regex.append((mod,pat,c))
    if exact:return (exact[0],'EXACT') if len(exact)==1 else (None,'DUPLICATE_EXACT')
    pref.sort(reverse=True);winner=pref[0] if pref else None
    if winner and winner[1]=='^~':return winner[2],'PREFIX_NO_REGEX'
    for mod,p,c in regex:
        # Explicit recognized literal-dot regex, and safe anchored literal prefix.
        if p in (r'/\.',r'(^|/)\.',r'~ /\.'):
            hit='/.' in uri
        elif re.fullmatch(r'\^/[A-Za-z0-9_/-]+',p):hit=uri.lower().startswith(p[1:].lower()) if mod=='~*' else uri.startswith(p[1:])
        else:return None,'UNMODELLED_PCRE'
        if hit:return c,'FIRST_REGEX'
    return (winner[2],'LONGEST_PREFIX') if winner else (server,'SERVER_DEFAULT')

def guard(m,c):
    rows=m.by[c]
    if any(d['name'] in ('if','rewrite','try_files','error_page','auth_request') for i in range(1,len(c)+1) for d in m.by[c[:i]]):return None
    ret=[d for d in rows if d['name']=='return']
    if len(ret)==1 and ret[0]['args'] and ret[0]['args'][0] in ('403','404','444'):return True
    if ret:return False
    v=val(m,c,'allow|deny')
    if v['status'] not in KNOWN:return None
    sat=val(m,c,'satisfy')
    if sat['status'] not in KNOWN or sat['values']!=[['all']]:return None
    # Deny all before any allow. Conditional access semantics are not guessed.
    return bool(v['evidence'] and v['evidence'][0]['name']=='deny' and v['evidence'][0]['args']==['all'])

def read_crypto_environment(path):
    if not path.is_file():return {'status':'MISSING_CAPTURE'}
    text=path.read_text(errors='replace');section=text.split('=== TLS 1.3 CIPHERS ===',1)[-1]
    suites=[line.split()[0] for line in section.splitlines() if re.match(r'^TLS_[A-Z0-9_]+\s+TLSv1\.3\s',line)]
    m=re.search(r'built with OpenSSL (\S+)',text)
    version=m[1] if m else None
    return {'status':'CAPTURED_LAB_ONLY','source':str(path),'sha256':hashlib.sha256(path.read_bytes()).hexdigest(),'nginx_openssl_version':version,'tls13_suites':suites,'runtime_validation':'PENDING'}

@lru_cache(maxsize=256)
def expand_ciphers(expr,expected_version):
    # Optional offline expansion only; no shell, no socket, no config execution.
    # Never infer the library deployed on a public repository from the local CLI.
    if not expected_version:return {'status':'NO_LIBRARY_VERSION_EVIDENCE'}
    if not expr or expr.startswith('-') or len(expr)>4096 or not re.fullmatch(r'[A-Za-z0-9_@!:+,= .\-]+',expr):return {'status':'UNSUPPORTED_CIPHER_EXPRESSION'}
    exe=shutil.which('openssl')
    if not exe:return {'status':'OPENSSL_NOT_AVAILABLE'}
    try:
        version=subprocess.run([exe,'version'],capture_output=True,text=True,timeout=5,check=True).stdout.strip()
        if version.split()[1]!=expected_version:return {'status':'LOCAL_LIBRARY_VERSION_MISMATCH','local_version':version,'expected_version':expected_version}
        r=subprocess.run([exe,'ciphers','-s','-v','-tls1_2',expr],capture_output=True,text=True,timeout=5)
        if r.returncode:return {'status':'EXPANSION_FAILED','error':r.stderr[:500]}
        lines=[line for line in r.stdout.splitlines() if line and 'TLSv1.3' not in line]
        return {'status':'EXPANDED_LOCAL_CLI_ONLY','library':version,'expression':expr,'suites':[line.split()[0] for line in lines], 'review_candidates':[line.split()[0] for line in lines if 'Au=None' in line or 'Enc=None' in line or 'Mac=MD5' in line or 'RC4' in line or '3DES' in line or 'DES-CBC' in line or 'Kx=RSA' in line or ('Mac=AEAD' not in line)],'runtime_validation':'PENDING'}
    except (subprocess.SubprocessError,OSError,IndexError) as e:return {'status':'EXPANSION_FAILED','error':str(e)}

def crypto_evidence(ir,m,x):
    if not complete(ir):return {'status':'INCOMPLETE_CONTEXT'}
    if ir.get('kind')!='synthetic':return {'status':'DEPLOYMENT_LIBRARY_NOT_ESTABLISHED'}
    report={'status':'LAB_ASSUMPTION_ONLY','captured_environment':CRYPTO_ENV,'tls12_expression_expansions':[],'runtime_validation':'PENDING'}
    if not CRYPTO_EXEC:return report
    for c in m.contexts:
        if not c:continue
        server=m.labels[c][-1].startswith('server ')
        names=[]
        if server and any(d['name']=='listen' and 'ssl' in d['args'] for d in m.by[c]):names.append('ssl_ciphers')
        if any(d['name']=='proxy_pass' and d['args'] and d['args'][0].startswith('https://') for d in m.by[c]):names.append('proxy_ssl_ciphers')
        for n in names:
            rows=[]
            for i in range(len(c),0,-1):
                rows=[d for d in m.by[c[:i]] if d['name']==n]
                if rows:break
            if len(rows)==1 and len(rows[0]['args'])==1:
                ex=expand_ciphers(rows[0]['args'][0],CRYPTO_ENV.get('nginx_openssl_version'));report['tls12_expression_expansions'].append({'context':m.labels[c],'directive':n,'evidence':evidence(rows[0]),'analysis':ex})
            else:report['tls12_expression_expansions'].append({'context':m.labels[c],'directive':n,'analysis':{'status':'NO_UNAMBIGUOUS_EXPLICIT_EXPRESSION'}})
    return report

def nginx_check(ir,k,m):
    if k not in CHANGED_NG:return OLD_NG(ir,k,m)
    ctx=[c for c in m.contexts if c and m.labels[c][-1].split(' ',1)[0] in ('server','location')];servers=[c for c in ctx if m.labels[c][-1].startswith('server ')]
    p=POL['nginx'];checks=[]
    if k=='4.1.5':
        x=crypto_check.check(ir,m);x['runtime_crypto_validation']='PENDING';x['semantic_scope']='CIS strict TLS 1.3 configured baseline; actual suites not negotiated';x['crypto_evidence']=crypto_evidence(ir,m,x);return x
    if k=='4.1.8':
        for c in ctx:
            if any(c[:len(s)]==s and any(d['name']=='listen' and 'ssl' in d['args'] for d in m.by[s]) for s in servers):
                checks.append(check(m,c,'add_header',hsts))
        return agg(ir,m,checks,'HSTS_MIN_1_YEAR_SUBDOMAINS_ALWAYS')
    if k=='4.1.10':
        for c in ctx:
            for d in m.by[c]:
                if d['name']!='proxy_pass' or not d['args']:continue
                u=d['args'][0]
                if u.startswith('http://'):continue
                if not u.startswith('https://') or '$' in u:checks.append(direct(m,c,'backend_scheme',None,[d]));continue
                try:host=urlsplit(u).hostname
                except ValueError:host=None
                if not host:checks.append(direct(m,c,'backend_identity',None,[d]));continue
                upstreams={d0['args'][0].lower() for d0 in ir['directives'] if d0['name']=='upstream' and d0['args']}
                expected=p['backend_identity_map'].get(host,None if host in upstreams else host)
                checks.extend([check(m,c,'proxy_ssl_verify',lambda v:v==[['on']]),check(m,c,'proxy_ssl_trusted_certificate',lambda v:bool(len(v)==1 and len(v[0])==1 and v[0][0] and '$' not in v[0][0]),True),check(m,c,'proxy_ssl_name',lambda v:False if not v else None if '$' in v[0][0] or expected is None else len(v)==1 and len(v[0])==1 and v[0][0].lower().rstrip('.')==expected.lower().rstrip('.'),True)])
        return agg(ir,m,checks,'CIS_BACKEND_VERIFY_CA_EXPLICIT_IDENTITY')
    if k=='5.1.1':
        for c in ctx:
            if not any(d['name']=='proxy_pass' for d in m.by[c]):continue
            v=val(m,c,'allow|deny');sat=val(m,c,'satisfy');ok=None;witness=None
            if v['status'] in KNOWN and sat['status'] in KNOWN and sat['values']==[['all']]:
                rows=v['evidence'];tokens=[d['args'][0] for d in rows if len(d['args'])==1 and d['args'][0]!='all'];nets=p['approved_client_networks']
                try:
                    if any(len(d['args'])!=1 or d['args'][0]=='unix:' for d in rows):raise ValueError('unsupported ACL')
                    for ip in ip_axes(tokens+nets):
                        if ip_in(ip,nets):continue
                        decision=next((d['name'] for d in rows if d['args'][0]=='all' or ip_in(ip,d['args'])), 'allow')
                        if decision=='allow':witness=ip;break
                    ok=witness is None
                except (ValueError,TypeError):pass
            checks.append(direct(m,c,'effective_ip_policy',ok,[],resolution=v,witness_ip=witness,approved_networks=p['approved_client_networks']))
        return agg(ir,m,checks,'ORDERED_EFFECTIVE_IP_RESTRICTION')
    if k in ('5.2.4','5.2.5'):
        conn=k=='5.2.4';name='limit_conn' if conn else 'limit_req';zones={};duplicates=set()
        for d in ir['directives']:
            a=d['args']
            if d['name']!=name+'_zone' or not a:continue
            z=next((x[5:].split(':')[0] for x in a if x.startswith('zone=')),None)
            if not z:continue
            if z in zones:duplicates.add(z)
            rate=next((x[5:] for x in a if x.startswith('rate=')),'1r/s');match=re.fullmatch(r'(\d+)r/([sm])',rate)
            zones[z]=(a[0],Fraction(int(match[1]),60 if match[2]=='m' else 1) if match else None,d)
        paths=p['connection_limit_paths' if conn else 'rate_limit_paths']
        for c in ctx:
            if not any(d['name']=='proxy_pass' for d in m.by[c]):continue
            block=ir['directives'][c[-1]]; path=block['args'][-1] if block['name']=='location' and block['args'] else '/'
            if not any(path.startswith(t) for t in paths):continue
            v=val(m,c,name);ok=None;ev=[]
            if v['status'] in KNOWN:
                outcomes=[]
                for a in v['values']:
                    if not a:continue
                    z=a[0] if conn else next((t[5:] for t in a if t.startswith('zone=')),'')
                    if z in duplicates:outcomes.append(None);continue
                    if z not in zones:outcomes.append(False);continue
                    key,rate,zd=zones[z];ev.append(zd)
                    if key not in ('$remote_addr','$binary_remote_addr'):outcomes.append(False);continue
                    if conn:outcomes.append(0<int(a[1])<=p['max_connections_per_ip'] if len(a)==2 and a[1].isdigit() else None)
                    else:
                        b=next((t[6:] for t in a if t.startswith('burst=')),'0');outcomes.append(0<rate<=p['max_requests_per_second'] and 0<=int(b)<=p['max_burst'] if rate is not None and b.isdigit() else None)
                ok=True if True in outcomes else None if None in outcomes else False
            checks.append(direct(m,c,name+'_threshold',ok,ev,applied=v,policy=p['max_connections_per_ip'] if conn else {'rate':p['max_requests_per_second'],'burst':p['max_burst']}));checks.append(check(m,c,name+'_dry_run',lambda v:v==[['off']]))
        return agg(ir,m,checks,'PER_IP_ZONE_AND_LAB_THRESHOLD')
    if k=='2.4.1':
        for c in servers:
            rows=[d for d in m.by[c] if d['name']=='listen']; outcomes=[]
            for d in rows:
                a=d['args'][0] if d['args'] else ''
                if a.isdigit():host,port='0.0.0.0',int(a)
                else:
                    ma=re.fullmatch(r'(\[[^\]]+\]|[^:]+):(\d+)',a)
                    if not ma:outcomes.append(None);continue
                    host,port=ma[1].strip('[]'),int(ma[2]);host='0.0.0.0' if host=='*' else host
                try:outcomes.append(port in p['ports'] and ip_in(host,p['approved_bind_networks']))
                except ValueError:outcomes.append(None)
            if not rows:outcomes=[p['implicit_listener_port'] in p['ports'] and ip_in('0.0.0.0',p['approved_bind_networks'])]
            checks.append(direct(m,c,'approved_address_port',False if False in outcomes else None if None in outcomes else True,rows))
        return agg(ir,m,checks,'LAB_APPROVED_ADDRESS_PORT')
    if k in ('2.5.3','EXT-04','EXT-03'):
        for s in servers:
            locs=[c for c in ctx if c[:-1]==s and ir['directives'][c[-1]]['name']=='location']
            specs=[(c,ir['directives'][c[-1]]['args']) for c in locs]
            targets=[]
            if k=='2.5.3':uris={'/.env','/.git/config','/nested/.env'}
            elif k=='EXT-04':
                targets=[x for x in p['sensitive_location_patterns'] if x.startswith('/')];uris={x.rstrip('/')+'/probe' for x in targets}|set(targets)
            else:
                targets=[a[-1] for c,a in specs if a and a[-1] in p['admin_locations']]
                if not targets:continue
                uris=set(targets)|{t.rstrip('/')+'/probe' for t in targets}
            # Include each literal exception / competing prefix. This catches overrides
            # outside the original three witness paths. Arbitrary PCRE/nesting remains UNKNOWN.
            for c,a in specs:
                if not a:continue
                mod=a[0] if len(a)==2 else '';pat=a[-1]
                if mod in ('~','~*') and re.fullmatch(r'\^/[A-Za-z0-9_/-]+',pat):pat=pat[1:];mod='regex_prefix'
                if mod in ('','^~','=','regex_prefix') and pat.startswith('/'):
                    if k=='2.5.3':
                        if '/.' in pat:uris.add(pat)
                        if mod!='=':uris.add(pat.rstrip('/')+'/.6nlg_probe')
                    else:
                        if any(pat.startswith(t) for t in targets):
                            uris.add(pat)
                            if mod!='=':uris.add(pat.rstrip('/')+'/probe')
                        for t in targets:
                            if t.startswith(pat):uris.add(t)
            for uri in sorted(uris):
                c,reason=selected_location(ir,m,s,uri)
                if c is None:checks.append(direct(m,s,'location_selection',None,uri=uri,reason=reason));continue
                ok=guard(m,c)
                if k=='EXT-03' and ok is not True:
                    a=val(m,c,'auth_basic');f=val(m,c,'auth_basic_user_file');sat=val(m,c,'satisfy');ret=[d for d in m.by[c] if d['name']=='return']
                    if ret or sat['status'] not in KNOWN or sat['values']!=[['all']]:ok=None
                    elif a['status'] in KNOWN and a['values'] not in ([],[['off']]) and f['status'] in KNOWN and f['values']:ok=True
                    elif a['status'] in KNOWN and a['values']==[['off']]:ok=False
                    else:ok=None if ok is None else False
                checks.append(direct(m,c,'protected_uri',ok,m.by[c],uri=uri,selection=reason))
        return agg(ir,m,checks,'LOCATION_PRECEDENCE_POLICY_PROBES_NOT_EXHAUSTIVE')
    raise KeyError(k)

# Capture local evidence separately. Never promote a partial global verdict to PASS.
def compatibility_ir(ir):
    # Correct only known V5 classifier omissions, never suspicious or unknown tokens.
    if ir['device']['vendor']!='nginx':return ir
    mapping={'autoindex':'content','limit_conn_dry_run':'resource_limits','limit_req_dry_run':'resource_limits','ssl_conf_command':'tls','proxy_ssl_conf_command':'tls'}
    known=[]; retained=[]
    for d in ir.get('classification_diagnostics',[]):
        name=d.get('name'); matches=[x for x in ir['directives'] if all(x.get(k)==d.get(k) for k in ('name','source','line','context'))]
        if name in mapping and d.get('reason')=='UNMAPPED_DIRECTIVE' and matches and all(not x['is_block'] and len(x['args'])==(2 if name.endswith('conf_command') else 1) and (name.endswith('conf_command') or x['args'][0] in ('on','off')) for x in matches):known.append(d)
        else:retained.append(d)
    if not known:return ir
    j=dict(ir);j['classification_diagnostics']=retained;j['resolved_classification_diagnostics']=known
    j['groups']={k:list(v) for k,v in ir.get('groups',{}).items()}
    for d in known:
        g=mapping[d['name']];j['groups'].setdefault(g,[])
        for x in ir['directives']:
            if all(x.get(k)==d.get(k) for k in ('name','source','line','context')) and x not in j['groups'][g]:j['groups'][g].append(x)
    return j

def audit(ir):
    ir=compatibility_ir(ir)
    ACL_CACHE.clear();base.squid=squid_check;base.nginx=nginx_check
    rows=base.audit(ir)
    for r in rows:
        if r['status']=='UNKNOWN' and not complete(ir):
            names={'2.4.1':{'listen'},'2.4.2':{'listen','server_name','return','ssl_reject_handshake'},'2.4.3':{'keepalive_timeout'},'2.4.4':{'send_timeout'},'2.5.1':{'server_tokens'},'EXT-02':{'autoindex'},'4.1.4':{'ssl_protocols','proxy_ssl_protocols'},'4.1.5':{'ssl_protocols','proxy_ssl_protocols','ssl_ciphers','proxy_ssl_ciphers','ssl_prefer_server_ciphers'},'4.1.8':{'add_header','listen'},'4.1.10':{'proxy_pass','proxy_ssl_verify','proxy_ssl_name','proxy_ssl_trusted_certificate'},'5.2.4':{'limit_conn','limit_conn_zone','limit_conn_dry_run'},'5.2.5':{'limit_req','limit_req_zone','limit_req_dry_run'},'SQ-18':{'tls_outgoing_options'},'SQ-19':{'connect_timeout'},'SQ-13':{'http_port','https_port'}}.get(r['id'],{'http_access','acl'} if r['vendor']=='squid' and r['id'] in STATIC_SQ|{'SQ-02','SQ-04','SQ-05','SQ-11','SQ-12'} else set())
            obs=[evidence(d) for d in ir['directives'] if d['name'] in names];r['partial_observations']=obs[:30]
            risky={'2.5.1':('server_tokens',['on']),'EXT-02':('autoindex',['on']),'4.1.10':('proxy_ssl_verify',['off']),'5.2.4':('limit_conn_dry_run',['on']),'5.2.5':('limit_req_dry_run',['on'])}.get(r['id'])
            r['local_risk_indicators']=[d for d in obs if risky and (d['name'],d['args'])==risky]
            r['local_observation_scope']='explicit tokens only; applicability, inherited value and global verdict unconfirmed'
            r['scope']='partial evidence; global verdict not established'
        r['full_cis_compliance']='NOT_ASSESSED' if r['vendor']=='nginx' and not r['id'].startswith('EXT') else None
    return rows

# V3 parser -> actual V5 enrichment -> final engine. Oracles authored as expectations,
# not generated from engine verdicts. Prior assertions with changed scope are retained
# in separate baseline comparison; incompatible expectations are not silently counted.
def fixture(v,t,full):
    ds=list(flatten((squid if v=='squid' else nginx)(t,'oracle.conf')))
    groups={g:[d for d in ds if d['name'] in names] for g,names in GROUPS.items()}
    j=dict(device={'vendor':v},kind='synthetic',source='oracle.conf',directives=ds,groups=groups,context_complete=full,issues=[],includes=[],reference_dependencies=[],ordered_access_rules=[d for d in ds if d['name']=='http_access'])
    return enrich(j)

def main():
    global CRYPTO_ENV,CRYPTO_EXEC
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--root',type=Path,default=ROOT);ap.add_argument('--ir-dir',default='output/ir_validation');ap.add_argument('--policy',type=Path);ap.add_argument('--out',default='output/audit_final_v3');ap.add_argument('--only-tests',action='store_true');ap.add_argument('--crypto-environment',type=Path,default=Path('reports/crypto_environment.txt'));ap.add_argument('--expand-ciphers',action='store_true',help='optional local offline OpenSSL expansion; requires matching captured version');a=ap.parse_args()
    CRYPTO_ENV=read_crypto_environment(a.crypto_environment);CRYPTO_EXEC=a.expand_ciphers
    base.POL=POL
    out=a.root/a.out;out.mkdir(parents=True,exist_ok=True);dump(out/'benchmark_policy.json',POL)
    tests(out)
    complex_result=complex_benchmark(a.root,out)
    extra_result=extra_benchmark(out)
    original=json.loads((out/'benchmark.json').read_text())
    dump(out/'validation_summary.json',{'historical':{'cases':original['cases'],'matches':original['matches']},'complex':{'cases':complex_result['assertions'],'matches':complex_result['matches']},'adversarial':{'cases':extra_result['cases'],'matches':extra_result['matches']},'total_cases':original['cases']+complex_result['assertions']+extra_result['cases'],'total_matches':original['matches']+complex_result['matches']+extra_result['matches'],'native_validation':'NOT_RUN','runtime_validation':'PENDING','policy_scope':'laboratory, HSTS minimum 1 year retained for historical comparability'})
    if a.policy:
        custom=json.loads(a.policy.read_text())
        for v in ('squid','nginx'):POL[v].update(custom.get(v,{}))
        POL['name']=custom.get('name','User policy')
    dump(out/'policy_effective.json',POL);dump(out/'crypto_environment_evidence.json',CRYPTO_ENV)
    if a.only_tests:return
    src=a.root/a.ir_dir;files=sorted(src.rglob('*.json'))
    if not files:raise SystemExit('No IR files in '+str(src))
    counts=collections.Counter();by=collections.defaultdict(collections.Counter);changes=collections.Counter();unknown=collections.Counter();cohort=collections.defaultdict(collections.Counter);n=0;anomalies=[];errors=[];local_count=0;local_risk_count=0;prior=a.root/'output/audit_final_v2/results'
    for f in files:
        try:
            ir=json.loads(f.read_text());v=ir['device']['vendor'];rr=audit(ir);n+=1
            if any('blockedhttp_access' in d['args'] for d in ir['directives']):anomalies.append(str(f.relative_to(src)))
            assert len(rr)==(20 if v=='squid' else 46)
            prev=prior/f.relative_to(src);old={x['id']:x['status'] for x in json.loads(prev.read_text())['results']} if prev.is_file() else {}
            for r in rr:
                k,s=r['id'],r['status'];counts[s]+=1;by[k][s]+=1;cohort[v+('_complete' if complete(ir) else '_incomplete')][s]+=1
                if s=='UNKNOWN':
                    unknown[(k,r['reason'])]+=1
                    local_count+=bool(r.get('partial_observations'));local_risk_count+=bool(r.get('local_risk_indicators'))
                if k in old and old[k]!=s:changes[(k,old[k],s)]+=1
            dump(out/'results'/f.relative_to(src),{'source':ir['source'],'input_sha256':hashlib.sha256(f.read_bytes()).hexdigest(),'results':rr})
        except Exception as e:errors.append({'file':str(f),'error':repr(e)})
    report=dict(processed=n,input_files=len(files),catalog=len(base.CAT),static_subchecks=54,manual=12,counts=dict(counts),by_rule=by,cohorts=cohort,unknown_reasons=[dict(rule=k,reason=r,count=c) for (k,r),c in unknown.items()],verdict_changes=[dict(rule=k,before=b,after=s,count=c) for (k,b,s),c in changes.items()],anomalies=anomalies,errors=errors,unknown_with_local_evidence=local_count,unknown_with_local_risk_indicator=local_risk_count,full_cis_compliance='NOT_ASSESSED',runtime_validation='PENDING')
    dump(out/'report.json',report);print(json.dumps({k:report[k] for k in ('processed','input_files','counts','cohorts','anomalies','errors')},indent=2))
    if errors:raise SystemExit(2)

def tests(out):
    cases=[];revised=[]
    for i,(v,k,t,w,full) in enumerate(oldbench.cases,1):
        new=w
        if k=='4.1.8' and 'max-age=31536000' in t and 'includeSubDomains' not in t:new='FAIL'
        if k=='4.1.10' and w=='PASS' and 'proxy_ssl_name' not in t:new='FAIL'
        if k=='SQ-09' and w=='PASS' and 'auth_param' not in t:new='FAIL'
        if new!=w:revised.append(dict(case=i,rule=k,old_expected=w,new_expected=new,reason='strengthened CIS or 6NLG authentication criteria'))
        cases.append((v,k,t,new,full))
    def sq(k,t,w,f=True):cases.append(('squid',k,t,w,f))
    def ng(k,t,w,f=True):cases.append(('nginx',k,t,w,f))
    for k in ('SQ-06','SQ-07','SQ-08'):
        sq(k,'acl staff src 192.0.2.0/24\nacl safe port 443\nhttp_access allow staff safe\nhttp_access deny all\n','PASS')
        sq(k,'acl staff src 192.0.2.0/24\nacl unsafe port 8080\nhttp_access allow staff unsafe\nhttp_access deny all\n','FAIL')
    sq('SQ-01','acl broad src 0.0.0.0/0\nhttp_access allow broad\nhttp_access deny all\n','FAIL')
    sq('SQ-03','acl outside src 203.0.113.0/24\nhttp_access allow outside\nhttp_access deny all\n','FAIL')
    sq('SQ-03','acl approved src 192.0.2.0/24\nhttp_access deny !approved\nhttp_access allow all\nhttp_access deny all\n','PASS')
    sq('SQ-09','acl users proxy_auth REQUIRED\nacl clients src 192.0.2.0/24\nhttp_access allow clients\nhttp_access allow users\nhttp_access deny all\n','FAIL')
    sq('SQ-14','http_access deny all\n','PASS')
    sq('SQ-15','acl clients src 192.0.2.0/24\nacl safe dstdomain safe.example\nhttp_access allow clients safe\nhttp_access deny all\n','PASS')
    sq('SQ-16','acl remote dst 198.51.100.0/24\nhttp_access allow remote\nhttp_access deny all\n','PASS')
    sq('SQ-06','acl ext external helper\nhttp_access allow ext\nhttp_access deny all\n','UNKNOWN')
    sq('SQ-06','acl ext external helper\nhttp_access deny all\nhttp_access allow ext\n','PASS')
    sq('SQ-06','http_access allow all\n','UNKNOWN',False)
    sq('SQ-06','http_access deny all\n','PASS')
    for value,w in [('max-age=1','FAIL'),('max-age=31536000; includeSubDomains','PASS'),('max-age=63072000','FAIL'),('max-age=63072000; includeSubDomains; max-age=1','FAIL')]:
        ng('4.1.8','http { server { listen 443 ssl; add_header Strict-Transport-Security "'+value+'" always; } }',w)
    ng('4.1.8','http { add_header Strict-Transport-Security "max-age=63072000; includeSubDomains" always; server { listen 443 ssl; location / { add_header X-Test abc; } } }','FAIL')
    ng('4.1.8','http { server { listen 443 ssl; add_header Strict-Transport-Security "max-age=63072000; includeSubDomains"; } }','FAIL')
    for name,w in [('', 'FAIL'),('proxy_ssl_name backend.example;','PASS'),('proxy_ssl_name other.example;','FAIL'),('proxy_ssl_name $host;','UNKNOWN')]:
        ng('4.1.10','http { server { location / { proxy_pass https://backend.example; proxy_ssl_verify on; proxy_ssl_trusted_certificate ca.pem; '+name+' } } }',w)
    for rate,burst,w in [('100000r/s',0,'FAIL'),('10r/s',20,'PASS'),('600r/m',20,'PASS'),('601r/m',20,'FAIL'),('1r/s',21,'FAIL')]:
        ng('5.2.5','http { limit_req_zone $binary_remote_addr zone=lab:10m rate='+rate+'; server { location / { proxy_pass http://backend; limit_req zone=lab burst='+str(burst)+'; } } }',w)
    for lim,w in [(20,'PASS'),(21,'FAIL')]:ng('5.2.4','http { limit_conn_zone $binary_remote_addr zone=lab:10m; server { location / { proxy_pass http://backend; limit_conn lab '+str(lim)+'; } } }',w)
    ng('2.5.3',r'http { server { location ~ /\. { return 404; } location = /.env { proxy_pass http://backend; } } }','FAIL')
    ng('2.5.3',r'http { server { location ~ /\. { return 404; } location ^~ /nested/ { proxy_pass http://backend; } } }','FAIL')
    ng('2.5.3',r'http { server { location ~ /\. { return 404; } location / { proxy_pass http://backend; } } }','PASS')
    ng('EXT-04','http { server { location /private/ { deny all; } location = /private/probe { proxy_pass http://backend; } } }','FAIL')
    ng('2.4.1','http { server { listen [::1]:443 ssl; } }','PASS')
    ng('2.4.1','http { server { listen 127.0.0.1:9000; } }','FAIL')
    tls=[('listen 443 ssl; ssl_protocols TLSv1.3;','PASS',True),('listen 443 ssl; ssl_protocols TLSv1.2 TLSv1.3;','FAIL',True),('listen 443 ssl; ssl_protocols TLSv1.3; ssl_prefer_server_ciphers on;','FAIL',True),('listen 443 ssl; ssl_protocols TLSv1.3;','UNKNOWN',False),('listen 443 ssl;','UNKNOWN',True),('listen 80;','N/A',True),('location / { proxy_pass https://backend; proxy_ssl_protocols TLSv1.3; }','PASS',True),('location / { proxy_pass https://backend; proxy_ssl_protocols TLSv1.2; }','FAIL',True),('location / { proxy_pass $backend; }','UNKNOWN',True),('listen 443 ssl; ssl_protocols TLSv1.3; ssl_conf_command Ciphersuites TLS_AES_128_GCM_SHA256;','UNKNOWN',True)]
    for t,w,f in tls:ng('4.1.5','http { server { '+t+' } }',w,f)
    sq('SQ-09','auth_param basic program /usr/lib/squid/basic_ncsa_auth /etc/squid/users\nacl users proxy_auth REQUIRED\nhttp_access allow users\nhttp_access deny all\n','PASS')
    ng('2.5.3',r'http { server { location ~ /\. { return 404; } location = /elsewhere/.secret { proxy_pass http://backend; } } }','FAIL')
    ng('2.5.3',r'http { server { location ~ /\. { return 404; } location ^~ /other/ { proxy_pass http://backend; } } }','FAIL')
    ng('EXT-04','http { server { location /private/ { return 403; } location /private/elsewhere/ { proxy_pass http://backend; } } }','FAIL')
    ng('5.1.1','http { server { location / { proxy_pass http://backend; deny 203.0.113.0/24; allow 192.0.2.0/24; deny all; } } }','PASS')
    ng('5.1.1','http { server { location / { proxy_pass http://backend; allow 203.0.113.0/24; deny all; } } }','FAIL')
    ng('5.1.1','http { server { location / { proxy_pass http://backend; allow 192.0.2.0/24; deny all; satisfy any; } } }','UNKNOWN')
    ng('4.1.10','http { upstream group { server 192.0.2.5:443; } server { location / { proxy_pass https://group; proxy_ssl_verify on; proxy_ssl_trusted_certificate ca; proxy_ssl_name backend.example; } } }','UNKNOWN')
    results=[]
    for i,(v,k,t,w,full) in enumerate(cases,1):
        ir=fixture(v,t,full);actual=next(x for x in audit(ir) if x['id']==k)
        results.append(dict(case=i,rule=k,vendor=v,expected=w,actual=actual['status'],match=w==actual['status'],reason=actual['reason'],config=t,normalization_diagnostics=ir.get('classification_diagnostics',[])))
    covered={r['rule'] for r in results};target={r['id'] for r in base.CAT}-base.MANUAL
    assert covered==target,(target-covered,covered-target)
    report=dict(cases=len(results),covered=len(covered),matches=sum(r['match'] for r in results),mismatches=[r for r in results if not r['match']],revised_oracles=revised,results=results,scope='V3 parser -> V5 enrichment -> static engine; not native execution')
    dump(out/'benchmark.json',report);print(json.dumps({k:v for k,v in report.items() if k not in ('results','mismatches')},indent=2),flush=True)
    if report['mismatches']:
        for r in report['mismatches']:print('MISMATCH',r['case'],r['rule'],r['expected'],r['actual'],r['reason'],flush=True)
        raise SystemExit('Benchmark has mismatches; see benchmark.json. Corpus audit not started.')

def partition_manager(ir,limit=100000):
    a=Abstract(ir); rules=a.rules; axes={}; values={}; unsupported=set()
    for r in rules:
        for t in r['args'][1:]:
            k=t.lstrip('!')
            if k=='all' and k not in a.defs:continue
            if k=='manager' and k not in a.defs:axes['manager']=[False,True];continue
            ds=a.defs.get(k,[]); ts={d['args'][1] for d in ds}
            if len(ts)!=1 or not ts<= {'src','dst','port','method','dstdomain','proxy_auth'}:unsupported.add(k);continue
            typ=next(iter(ts)); vals=[v for d in ds for v in d['args'][2:]]
            if typ=='proxy_auth':
                if all(d['args'][2:]==['REQUIRED'] for d in ds):axes['authenticated']=[False,True]
                else:unsupported.add(k)
                continue
            if not vals or any(v.startswith(('-','/')) for v in vals):unsupported.add(k);continue
            values.setdefault(typ,set()).update(vals)
    try:
        for typ,vs in values.items():
            if typ in ('src','dst'):
                out=[]
                for version,bits in [(4,32),(6,128)]:
                    boundaries={0,2**bits}
                    for v in vs:
                        if '-' in v:
                            lo,hi=map(ipaddress.ip_address,v.split('-',1))
                            if lo.version!=hi.version or int(lo)>int(hi):raise ValueError(v)
                        else:
                            n=ipaddress.ip_network(v,strict=False);lo,hi=n.network_address,n.broadcast_address
                        if lo.version==version:boundaries.update((int(lo),int(hi)+1))
                    cls=ipaddress.IPv4Address if version==4 else ipaddress.IPv6Address
                    out.extend(str(cls(x)) for x in sorted(boundaries)[:-1])
                axes[typ]=out
            elif typ=='port':
                boundaries={1,65536}
                for v in vs:
                    m=re.fullmatch(r'(\d+)(?:-(\d+))?',v)
                    if not m:raise ValueError(v)
                    lo,hi=int(m[1]),int(m[2] or m[1]);
                    if not 1<=lo<=hi<=65535:raise ValueError(v)
                    boundaries.update((lo,hi+1))
                axes[typ]=sorted(boundaries)[:-1]
            elif typ=='method':axes[typ]=sorted(vs)+[next('OTHER'+str(i) for i in itertools.count() if 'OTHER'+str(i) not in vs)]
            else:
                # Exact/suffix domain patterns: each domain, a fresh child, and an unrelated name.
                domains={v.lower().lstrip('.').rstrip('.') for v in vs}
                if any(not re.fullmatch(r'[a-z0-9_-]+(?:\.[a-z0-9_-]+)*',v) for v in domains):raise ValueError('domain')
                label=next('other'+str(i) for i in itertools.count() if not any('other'+str(i) in v.split('.') for v in domains))
                axes['host']=sorted(domains|{label+'.'+v for v in domains}|{label+'.'+label})
    except ValueError:return None,'UNSUPPORTED_ACL_VALUE'
    import math
    if math.prod(map(len,axes.values()))>limit:return None,'PARTITION_BUDGET_EXCEEDED'
    if unsupported:return None,'UNSUPPORTED_ACL_TYPES:'+','.join(sorted(unsupported))
    if not complete(ir):return None,'INCOMPLETE_CONTEXT'
    reachable=set(); possible=set(); conflicts={}; count=0
    for combo in itertools.product(*axes.values()):
        req=dict(zip(axes,combo));count+=1
        matches=[all3(a.match(t,req) for t in d['args'][1:]) for d in rules]
        if None in matches:return None,'UNRESOLVED_PREDICATE'
        hit=[i for i,v in enumerate(matches) if v]
        possible.update(hit)
        if not hit:continue
        first=hit[0];reachable.add(first)
        for j in hit[1:]:
            # terminal deny-all is an intentional default unless its predicate is identical to earlier rule.
            if rules[first]['args'][0]=='allow' and rules[j]['args'][0]=='deny' and (rules[j]['args'][1:]!=['all'] or rules[first]['args'][1:]==['all']):
                conflicts.setdefault(j,{'request':req,'allow':evidence(rules[first]),'later_deny':evidence(rules[j]),'decision':'ALLOW'})
    return {'shadowed':sorted(possible-reachable),'conflicts':list(conflicts.values()),'partition_cells':count},'FINITE_STATIC_PREDICATE_PARTITION'

# Final V3: narrowly scoped semantic corrections, no changes to previous modules.
V2_NGINX=nginx_check
V2_SQUID=squid_check
V2_GUARD=guard
V2_PARTITION=base.evaluate_partition

def partition_v3(ir,limit=100000):
    # Extend the existing exact partition only for the built-in manager predicate.
    # It is modelled as a request-class bit, not an actual cache-manager transaction.
    return partition_manager(ir,limit) if any(d['name']=='http_access' and any(t.lstrip('!')=='manager' for t in d['args'][1:]) for d in ir['directives']) else V2_PARTITION(ir,limit)

# method branches inherit the nearest allow/deny list as a unit. Only a simple
# limit_except block is supported; arbitrary rewrite/auth modules remain unknown.
def ip_policy_v3(ir,m):
    checks=[];nets=POL['nginx']['approved_client_networks']
    for c in m.contexts:
        if not c or not any(d['name']=='proxy_pass' for d in m.by[c]):continue
        ancestors=[d for i in range(1,len(c)+1) for d in m.by[c[:i]]]
        blocks=[d for d in m.by[c] if d['name']=='limit_except' and d['is_block']]
        if not blocks:
            # The existing evaluator handles ordinary contexts; do not override it here.
            v=val(m,c,'allow|deny');sat=val(m,c,'satisfy');branches=[('all',v,sat)]
        else:
            if len(blocks)!=1 or any(d['name'] in ('if','rewrite','return','try_files','error_page','auth_request','real_ip_header','set_real_ip_from') for d in ancestors):
                checks.append(direct(m,c,'method_ip_policy',None,ancestors,reason='UNSUPPORTED_CONDITIONAL_FLOW'));continue
            b=blocks[0];idx=next(i for i,d in enumerate(ir['directives']) if d is b);child=m.by[c+(idx,)]
            if not b['args'] or any(not re.fullmatch('[A-Z]+',x) for x in b['args']) or any(d['is_block'] or d['name'] not in ('allow','deny','satisfy','auth_basic','auth_basic_user_file') for d in child):
                checks.append(direct(m,c,'method_ip_policy',None,child,reason='UNSUPPORTED_LIMIT_EXCEPT'));continue
            def nearest(names,extra=()):
                for ds in [extra]+[m.by[c[:i]] for i in range(len(c),0,-1)]:
                    r=[d for d in ds if not d['is_block'] and d['name'] in names]
                    if r:return r
                return []
            def resolved(names,extra=(),default=()):
                r=nearest(names,extra);return {'status':'EXPLICIT' if r else 'DEFAULT','evidence':[evidence(d) for d in r],'values':[d['args'] for d in r] if r else list(default)}
            methods=set(b['args']);methods.update(['HEAD'] if 'GET' in methods else [])
            branches=[(','.join(sorted(methods)),resolved({'allow','deny'}),resolved({'satisfy'},default=[['all']])),('other_methods',resolved({'allow','deny'},child),resolved({'satisfy'},child,[['all']]))]
        for method,v,sat in branches:
            ok=None;witness=None
            if v['status'] in KNOWN and sat['status'] in KNOWN and sat['values']==[['all']]:
                rows=v['evidence']
                try:
                    if any(len(d['args'])!=1 or d['args'][0]=='unix:' for d in rows):raise ValueError('unsupported ACL')
                    tokens=[d['args'][0] for d in rows if d['args'][0]!='all']
                    for ip in ip_axes(tokens+nets):
                        if ip_in(ip,nets):continue
                        if next((d['name'] for d in rows if d['args'][0]=='all' or ip_in(ip,d['args'])),'allow')=='allow':witness=ip;break
                    ok=witness is None
                except (ValueError,TypeError):pass
            checks.append(direct(m,c,'effective_ip_policy',ok,[],method_class=method,resolution=v,witness_ip=witness,approved_networks=nets))
    return agg(ir,m,checks,'METHOD_PARTITION_ORDERED_IP_POLICY')

def literal_binding(d):
    # NGINX listen PORT and *:PORT denote IPv4 wildcard binding.
    a=d['args'][0] if d['args'] else ''
    if re.fullmatch(r'[0-9]+',a):a='0.0.0.0:'+a
    ma=re.fullmatch(r'(\[[^\]]+\]|[^:]+):(\d+)',a)
    if not ma:return None
    try:
        ip=str(ipaddress.ip_address('0.0.0.0' if ma[1]=='*' else ma[1].strip('[]')));port=int(ma[2])
        return (ip,port) if 1<=port<=65535 else None
    except ValueError:return None

def redirect_target(ir,m,s,uri):
    rows=m.by[s];rets=[d for d in rows if d['name']=='return'];ls=[d for d in rows if d['name']=='listen']
    if len(rets)!=1 or len(ls)!=1 or any(d['name'] in ('if','rewrite','error_page','try_files') for d in rows):return None
    a=rets[0]['args'];b=literal_binding(ls[0])
    if len(a)!=2 or a[0] not in ('301','302','307','308') or not b or set(ls[0]['args'][1:])&{'ssl','quic','proxy_protocol'}:return None
    match=re.fullmatch(r'https://([A-Za-z0-9.-]+)(?::(\d+))?\$request_uri',a[1])
    if not match:return None
    host=match[1].lower();port=int(match[2] or 443)
    if not 1<=port<=65535:return None
    hits=[];ambiguous=False
    for c in m.contexts:
        if not c or not m.labels[c][-1].startswith('server ') or not m.labels[c][0].startswith('http '):continue
        names=[x.lower() for d in m.by[c] if d['name']=='server_name' for x in d['args']];listeners=[d for d in m.by[c] if d['name']=='listen']
        if not listeners:
            if host in names and port==80:ambiguous=True
            continue
        for d in listeners:
            bd=literal_binding(d)
            if bd is None:
                # Unmodelled hostname/address listener could shadow the destination.
                if not (d['args'] and d['args'][0].startswith('unix:')):ambiguous=True
                continue
            if bd[1]!=port:continue
            if bd==(b[0],port) and 'ssl' in d['args'] and host in names and not set(d['args'][1:])&{'quic','proxy_protocol'}:hits.append(c)
            elif host in names:ambiguous=True
            elif bd[0]!=b[0]:
                # Different address groups can select a different default vhost.
                # DNS and address selection are not established by this static model.
                ambiguous=True
    if len(hits)!=1 or ambiguous:return None
    return hits[0]

def nginx_v3(ir,k,m):
    if k=='5.1.1' and any(d['name']=='limit_except' for d in ir['directives']):return ip_policy_v3(ir,m)
    if k in ('EXT-04','2.5.3'):
        x=V2_NGINX(ir,k,m)
        # Re-evaluate only the failing source-server probes with an exact internal HTTPS target.
        checks=x.get('contexts',[])
        if not checks:return x
        for check0 in checks:
            uri=check0['resolution'].get('uri');cs=[tuple(check0['context_id'])] if 'context_id' in check0 else m.aliases.get(tuple(check0['context']),[])
            if not uri or len(cs)!=1:continue
            c=cs[0];s=next((c[:i] for i in range(1,len(c)+1) if m.labels[c[:i]][-1].startswith('server ')),None)
            if s is None:continue
            # Server rewrite phase precedes location access checks: do not trust a
            # local deny when an unconditional server redirect runs first.
            if not any(d['name']=='return' and d['args'] and d['args'][0] in ('301','302','307','308') for d in m.by[s]):continue
            target=redirect_target(ir,m,s,uri)
            if target is None:
                if any(d['name']=='return' and d['args'] and d['args'][0] in ('301','302','307','308') for d in m.by[s]):
                    check0['status']='UNKNOWN';check0['resolution']['redirect_resolution']='TARGET_NOT_UNAMBIGUOUS'
                continue
            dest,why=selected_location(ir,m,target,uri)
            # A server-level return/rewrite on the target can precede location access checks.
            if dest is None or any(d['name'] in ('return','rewrite','if','error_page','try_files') for i in range(1,len(target)+1) for d in m.by[target[:i]]):
                check0['status']='UNKNOWN';check0['resolution']['redirect_resolution']='TARGET_FLOW_NOT_MODELLED';continue
            ok=V2_GUARD(m,dest)
            check0['status']='PASS' if ok is True else 'FAIL' if ok is False else 'UNKNOWN'
            check0['resolution'].update(redirect_target=m.labels[target],target_location=m.labels[dest],target_selection=why,redirect_resolution='STATIC_VHOST_MATCH_DNS_NOT_VERIFIED',target_evidence=[evidence(d) for d in m.by[dest]])
        return agg(ir,m,checks,'LOCATION_PROBES_WITH_LITERAL_INTERNAL_REDIRECT')
    if k=='4.1.1':
        checks=[];servers=[c for c in m.contexts if c and m.labels[c][-1].startswith('server ')]
        for c in servers:
            rows=m.by[c];listeners=[d for d in rows if d['name']=='listen'];clear=not listeners or any(not set(d['args'])&{'ssl','quic'} for d in listeners)
            if not clear:continue
            ret=[d for d in rows if d['name'] in ('return','rewrite')]
            if len(ret)==1 and ret[0]['name']=='return' and ret[0]['args']==['444'] and not any(d['name'] in ('if','rewrite','error_page','try_files','proxy_pass') for d in rows):continue
            good=any(d['name']=='return' and len(d['args'])>=2 and d['args'][0] in ('301','302','307','308') and d['args'][1].startswith('https://') for d in ret)
            proxy=any(d['name']=='proxy_pass' for c0 in m.contexts if c0[:len(c)]==c for d in m.by[c0])
            checks.append(direct(m,c,'server_redirect',True if good and len(ret)==1 else False if not ret and proxy else None,ret))
        return agg(ir,m,checks,'HTTPS_REDIRECTION_EXCLUDING_EXPLICIT_REJECT_ONLY')
    return V2_NGINX(ir,k,m)

base.evaluate_partition=partition_v3
nginx_check=nginx_v3


def complex_benchmark(root,out):
    from parse_normalize_proxy_v3 import process
    here=root/'benchmark_complex_10';manifest=here/'manifest.json'
    if not manifest.is_file():raise SystemExit('Benchmark absent: extraire benchmark_complex_10.zip à la racine du projet')
    records=[]
    for item in json.loads(manifest.read_text()):
        path=(here/item['entry']).resolve();target=out/'complex'/item['id'];vendor=item['vendor']
        ast,raw=process(path,vendor,root.resolve(),'synthetic');ir=enrich(copy.deepcopy(raw));eff=compatibility_ir(ir);rows=audit(ir)
        actual={r['id']:r['status'] for r in rows};assert len(rows)==len(actual)==(20 if vendor=='squid' else 46)
        checks=[dict(rule=k,expected=w,actual=actual.get(k),match=w==actual.get(k)) for k,w in item['expected'].items()]
        conservation=list(flatten(ast))==raw['directives']==ir['directives'];chain=conservation and complete(eff) and not raw['issues']
        rec=dict(id=item['id'],vendor=vendor,source_sha256=hashlib.sha256(path.read_bytes()).hexdigest(),directives=len(raw['directives']),chain_ok=chain,checks=checks,counts=dict(collections.Counter(actual.values())),unknowns=[{'rule':r['id'],'reason':r['reason']} for r in rows if r['status']=='UNKNOWN'],includes=raw['includes'],issues=raw['issues'],classification_diagnostics=eff.get('classification_diagnostics',[]))
        for name,data in [('01_ast.json',ast),('01_parsing.json',raw),('02_ir_v5.json',ir),('03_audit.json',rows),('validation.json',rec)]:dump(target/name,data)
        records.append(rec);print(item['id'],'CHAIN',chain,'ORACLES',sum(c['match'] for c in checks),'/',len(checks),'UNKNOWN',len(rec['unknowns']),flush=True)
    checks=[c for r in records for c in r['checks']];summary=dict(configurations=len(records),chain_ok=sum(r['chain_ok'] for r in records),directives=sum(r['directives'] for r in records),assertions=len(checks),matches=sum(c['match'] for c in checks),mismatches=[dict(id=r['id'],**c) for r in records for c in r['checks'] if not c['match']],counts=dict(collections.Counter(s for r in records for s,n in r['counts'].items() for _ in range(n))),results=records,native_validation='NOT_RUN',manifest_sha256=hashlib.sha256(manifest.read_bytes()).hexdigest())
    dump(out/'benchmark_complex.json',summary)
    if len(records)!=10 or len(checks)!=53 or summary['chain_ok']!=10 or summary['mismatches']:raise SystemExit('Complex benchmark failed: inspect benchmark_complex.json')
    return summary

def extra_benchmark(out):
    # New expectations written separately from the original two benchmarks.
    sq='acl staff src 192.0.2.0/24\nacl restricted src 192.0.2.64/26\n'
    proxy='proxy_pass http://192.0.2.10; '
    def location(body):return 'http { server { location / { '+proxy+body+' } } }'
    def redirect(target='app.example',dest='location /private/ { return 403; }',extra=''):
        return 'http { server { listen 127.0.0.1:8080; server_name app.example; return 301 https://'+target+':8443$request_uri; } server { listen 127.0.0.1:8443 ssl; server_name app.example; '+dest+' } '+extra+' }'
    cases=[
      ('squid','SQ-04',sq+'http_access deny manager\nhttp_access allow staff\nhttp_access deny restricted\nhttp_access deny all\n','FAIL'),
      ('squid','SQ-05',sq+'http_access deny manager\nhttp_access deny restricted\nhttp_access allow staff\nhttp_access deny all\n','PASS'),
      ('squid','SQ-05',sq+'http_access deny !manager\nhttp_access deny all\n','PASS'),
      ('nginx','5.1.1',location('allow 192.0.2.0/24; deny all; limit_except GET { deny all; }'),'PASS'),
      ('nginx','5.1.1',location('allow 192.0.2.0/24; deny all; limit_except GET { allow all; }'),'FAIL'),
      ('nginx','5.1.1',location('allow all; limit_except GET { deny all; }'),'FAIL'),
      ('nginx','5.1.1',location('allow 192.0.2.0/24; deny all; limit_except GET { satisfy any; deny all; }'),'UNKNOWN'),
      ('nginx','EXT-04',redirect(),'PASS'),
      ('nginx','EXT-04',redirect(dest='location /private/ { proxy_pass http://192.0.2.10; }'),'FAIL'),
      ('nginx','EXT-04',redirect(target='unknown.example'),'UNKNOWN'),
      ('nginx','EXT-04',redirect(extra='server { listen 127.0.0.1:8443 ssl; server_name app.example; location /private/ { return 403; } }'),'UNKNOWN'),
      ('nginx','4.1.1','http { server { listen 80; return 444; } server { listen 80; return 301 https://$host$request_uri; } }','PASS'),
      ('nginx','EXT-04',redirect(extra='server { listen 127.0.0.2:8443 ssl; server_name app.example; location /private/ { return 403; } }'),'UNKNOWN'),
      ('nginx','EXT-04',redirect(dest='location /private/ { proxy_pass http://192.0.2.10; }').replace('return 301 https://app.example:8443$request_uri;','return 301 https://app.example:8443$request_uri; location /private/ { return 403; }'),'FAIL')] 
    rows=[]
    for i,(v,k,t,w) in enumerate(cases,1):
        r=next(x for x in audit(fixture(v,t,True)) if x['id']==k);rows.append(dict(case=i,vendor=v,rule=k,config=t,expected=w,actual=r['status'],match=r['status']==w,reason=r['reason']))
    report=dict(cases=len(rows),matches=sum(r['match'] for r in rows),mismatches=[r for r in rows if not r['match']],results=rows);dump(out/'benchmark_adversarial.json',report)
    if report['mismatches']:
        print(json.dumps(report['mismatches'],indent=2));raise SystemExit('Adversarial benchmark failed')
    return report

if __name__=='__main__':main()
