#!/usr/bin/env python3
"""Generate isolated audit fixtures, never deploy them on a public interface."""
import argparse, hashlib, json
from pathlib import Path
from jinja2 import Environment, StrictUndefined

SQ_BASE = '''http_port {{ port }}
acl clients src 192.0.2.0/24
acl Safe_ports port 80 443
acl SSL_ports port 443
acl CONNECT method CONNECT
{% if restrict_ports %}http_access deny !Safe_ports
http_access deny CONNECT !SSL_ports
{% endif %}{{ extra_acl }}
{{ before_allow }}
{% if open_access %}http_access allow all
{% else %}http_access allow clients{{ auth_suffix }}
{% endif %}{{ after_allow }}
http_access deny all
access_log {% if logging %}stdio:/var/log/squid/access.log{% else %}none{% endif %}
{{ extra }}
'''
NG_BASE = '''worker_processes 1;
error_log /var/log/nginx/error.log;
events { worker_connections 128; }
http {
    server_tokens {{ tokens }};
    client_max_body_size {% if weak_tls %}20m{% else %}1m{% endif %};
    access_log {{ access_log }};
    {{ http_extra }}
    server {
        listen {{ port }}{{ ssl_suffix }};
        server_name lab.example;
        {{ server_extra }}
        location / {
            proxy_pass http://{{ backend }};
            {{ location_extra }}
        }
        {{ locations }}
    }
    {{ extra_servers }}
}
'''
SQ_NAMES=['basic_forward','acl_filtering','authentication','domain_filtering','https_connect','logging','caching','acl_conflicts','parent_proxy','enterprise_forward']
NG_NAMES=['basic_reverse','load_balancing','https_tls','virtual_hosts','access_control','security_headers','rate_limiting','logging','nested_includes','enterprise_reverse']
SQ_PARTS={
'basic_forward':{},
'acl_filtering':{'extra_acl':'acl blocked src 192.0.2.128/25','before_allow':'http_access deny blocked'},
'authentication':{'extra_acl':'auth_param basic program /usr/lib/squid/basic_ncsa_auth /etc/squid/passwd\nacl authenticated proxy_auth REQUIRED','auth_suffix':' authenticated'},
'domain_filtering':{'extra_acl':'acl blocked dstdomain .blocked.example','before_allow':'http_access deny blocked'},
'https_connect':{'extra':'request_header_max_size 32 KB'},
'logging':{'extra':'logfile_rotate 5'},
'caching':{'extra':'cache_mem 64 MB\nmaximum_object_size 8 MB'},
'acl_conflicts':{'extra_acl':'acl blocked dstdomain .blocked.example','before_allow':'{% if not conflict %}http_access deny blocked\n{% endif %}','after_allow':'{% if conflict %}http_access deny blocked\n{% endif %}'},
'parent_proxy':{'extra':'cache_peer 192.0.2.20 parent 3128 0 no-query\nnever_direct allow all'},
'enterprise_forward':{'extra_acl':'acl blocked dstdomain .blocked.example\nacl staff src 192.0.2.0/25','before_allow':'http_access deny blocked','extra':'cache_mem 128 MB\nconnect_timeout 15 seconds\nlogfile_rotate 10'},
}
NG_PARTS={
'basic_reverse':{},
'load_balancing':{'http_extra':'upstream pool { least_conn; server 127.0.0.1:9001; server 127.0.0.1:9002; }','backend':'pool'},
'https_tls':{'ssl_suffix':' ssl','server_extra':'ssl_certificate /etc/nginx/certs/lab.crt;\n        ssl_certificate_key /etc/nginx/certs/lab.key;\n        ssl_protocols {% if weak_tls %}TLSv1 TLSv1.2{% else %}TLSv1.2 TLSv1.3{% endif %};'},
'virtual_hosts':{'extra_servers':'server { listen {{ port }}; server_name second.example; location / { proxy_pass http://127.0.0.1:9002; } }'},
'access_control':{'locations':'location /admin/ { {% if admin_restricted %}allow 192.0.2.0/24; deny all;{% endif %} proxy_pass http://127.0.0.1:9001; }'},
'security_headers':{'location_extra':'{% if headers %}add_header X-Content-Type-Options nosniff always; add_header X-Frame-Options DENY always;{% endif %}'},
'rate_limiting':{'http_extra':'limit_req_zone $binary_remote_addr zone=lab:10m rate=5r/s;','location_extra':'{% if rate %}limit_req zone=lab burst=10 nodelay;{% endif %}'},
'logging':{'server_extra':'{% if local_log_off %}access_log off;{% endif %}'},
'nested_includes':{'location_extra':'include snippets/proxy_headers.conf;'},
'enterprise_reverse':{'http_extra':'upstream pool { server 127.0.0.1:9001; server 127.0.0.1:9002; }\n    limit_req_zone $binary_remote_addr zone=lab:10m rate=10r/s;','backend':'pool','location_extra':'{% if rate %}limit_req zone=lab burst=10;{% endif %}\n            {% if headers %}add_header X-Content-Type-Options nosniff always;{% endif %}\n            proxy_set_header Host $host;','locations':'location /admin/ { {% if admin_restricted %}allow 192.0.2.0/24; deny all;{% endif %} proxy_pass http://pool; }'},
}
def save(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(data,encoding='utf-8')
def dump(path,data): save(path,json.dumps(data,indent=2,ensure_ascii=False)+'\n')
def template(base, parts, defaults):
    for k,v in (defaults | parts).items(): base=base.replace('{{ '+k+' }}',v)
    return base

def main():
    ap=argparse.ArgumentParser(); ap.add_argument('--root',type=Path,default=Path(__file__).resolve().parent.parent); args=ap.parse_args(); root=args.root.resolve()
    env=Environment(undefined=StrictUndefined,keep_trailing_newline=True,trim_blocks=True,lstrip_blocks=True)
    manifest=[]; seen=set()
    # Eight combinations of three independent controls, plus two targeted cases.
    for vendor,names,base,parts,defaults in [
        ('squid',SQ_NAMES,SQ_BASE,SQ_PARTS,dict(extra_acl='',before_allow='',after_allow='',auth_suffix='',extra='')),
        ('nginx',NG_NAMES,NG_BASE,NG_PARTS,dict(http_extra='',server_extra='',location_extra='',locations='',extra_servers='',ssl_suffix='',backend='127.0.0.1:9001'))]:
        for ti,name in enumerate(names,1):
            source=template(base,parts[name],defaults); tp=root/'templates'/vendor/(name+'.j2'); save(tp,source); renderer=env.from_string(source)
            for i in range(10):
                bits=i%8; a,b,c=(bool(bits&1),bool(bits&2),bool(bits&4)); special=i>=8
                params=dict(port=(3128 if vendor=='squid' else 8080)+(1 if i==9 else 0),open_access=a,logging=not b,restrict_ports=not c,conflict=special, tokens='on' if a else 'off',access_log='off' if b else '/var/log/nginx/access.log',weak_tls=c,admin_restricted=not c,headers=not c,rate=not c,local_log_off=special)
                # Additional targeted variants have an explicit structural difference, not merely a changed comment.
                text=renderer.render(**params)
                if special:
                    if vendor=='squid': text += 'shutdown_lifetime 3 seconds\n' if i==8 else 'request_timeout 60 seconds\n'
                    else: text=text.replace('worker_processes 1;', 'worker_processes 2;' if i==8 else 'worker_processes 3;',1)
                ident=f'{vendor[:2].upper()}-T{ti:02d}-{i+1:02d}'; folder=root/'corpus'/'synthetic'/vendor/ident; conf=folder/(vendor+'.conf'); save(conf,text)
                dependencies=[]
                if vendor=='nginx' and name=='nested_includes':
                    dep=folder/'snippets/proxy_headers.conf'; save(dep,'proxy_set_header Host $host;\nproxy_set_header X-Real-IP $remote_addr;\n'); dependencies.append(str(dep.relative_to(root)))
                if vendor=='nginx' and name=='https_tls': dependencies.extend(['/etc/nginx/certs/lab.crt','/etc/nginx/certs/lab.key'])
                if vendor=='squid' and name=='authentication': dependencies.extend(['/usr/lib/squid/basic_ncsa_auth','/etc/squid/passwd'])
                if vendor=='squid':
                    expected={'SQ-01-explicit-unrestricted-allow':'FAIL' if a else 'PASS','SQ-02-final-deny':'PASS','SQ-10-explicit-logging':'FAIL' if b else 'PASS','SQ-07-connect-guard-present':'FAIL' if c else 'PASS'}
                    if name=='acl_conflicts': expected['SQ-04-domain-deny-after-client-allow']='FAIL' if special else 'PASS'
                else:
                    expected={'NG-06-server-tokens':'FAIL' if a else 'PASS','NG-09-explicit-access-log':'FAIL' if b or (name=='logging' and special) else 'PASS'}
                    if name=='https_tls': expected['NG-03-tls-protocol-policy']='FAIL' if c else 'PASS'
                    if name in ('access_control','enterprise_reverse'): expected['NG-18-admin-explicit-deny']='FAIL' if c else 'PASS'
                    if name in ('security_headers','enterprise_reverse'): expected['NG-17-nosniff-present']='FAIL' if c else 'PASS'
                    if name in ('rate_limiting','enterprise_reverse'): expected['NG-11-rate-limit-present']='FAIL' if c else 'PASS'
                sha=hashlib.sha256(text.encode()).hexdigest(); duplicate=sha in seen; seen.add(sha)
                record=dict(id=ident,vendor=vendor,template=str(tp.relative_to(root)),config=str(conf.relative_to(root)),sha256=sha,duplicate=duplicate,parameters=params,dependencies=dependencies,native_validation='NOT_RUN',origin='synthetic',isolated_lab_only=True)
                dump(root/'scenarios'/vendor/(ident+'.json'),record)
                dump(root/'oracles'/vendor/(ident+'.json'),dict(id=ident,expected=expected,status='PROVISIONAL',basis='scenario parameters; independent manual and native validation required'))
                manifest.append(record)
    dump(root/'metadata'/'synthetic_manifest.json',manifest)
    report=dict(templates=20,generated=len(manifest),by_vendor={v:sum(r['vendor']==v for r in manifest) for v in ('squid','nginx')},unique_main_files=len(seen),duplicates=sum(r['duplicate'] for r in manifest),native_validated=0,oracles='PROVISIONAL')
    dump(root/'reports'/'generation.json',report); print(json.dumps(report,indent=2))
if __name__=='__main__': main()
