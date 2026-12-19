"""Hand-authored expected verdicts, independent of evaluator output; narrow static scope."""
import json,sys
from pathlib import Path
from parse_normalize_proxy_v3 import squid,nginx,flatten
from audit import audit,CAT,MANUAL
cases=[]
def sq(k,p,f):
 for t,w in [(p,'PASS'),(f,'FAIL')]:cases.append(('squid',k,t,w,True))
def ng(k,p,f,wrap=True):
 for t,w in [(p,'PASS'),(f,'FAIL')]:cases.append(('nginx',k,'http { server { '+t+' } }' if wrap else t,w,True))
a='acl staff src 192.0.2.0/24\n'; d='http_access deny all\n'; allow='http_access allow staff\n'; b='acl blocked src 192.0.2.128/25\n'; deny='http_access deny blocked\n'; ports='acl safe port 80 443\nacl ssl port 443\nacl tunnel method CONNECT\n'; guard='http_access deny !safe\nhttp_access deny tunnel !ssl\n'
sq('SQ-01',a+allow+d,'http_access allow all\n'+d);sq('SQ-02',d,allow);sq('SQ-03',a+allow+d,'http_access allow all\n'+d)
for k in ('SQ-04','SQ-05'):sq(k,a+b+deny+allow+d,a+b+allow+deny+d)
for k in ('SQ-06','SQ-07','SQ-08'):sq(k,a+ports+guard+allow+d,a+ports+allow+d)
sq('SQ-09','acl users proxy_auth REQUIRED\nhttp_access allow users\n'+d,a+allow+d);sq('SQ-10','access_log stdio:/tmp/access.log','access_log none');sq('SQ-12',d,d+d);sq('SQ-13','http_port 127.0.0.1:3128','http_port 3128');sq('SQ-14','http_access deny manager\n'+a+allow+d,a+allow+d);sq('SQ-15','acl blocked dstdomain .blocked.example\n'+deny+a+allow+d,a+allow+d);sq('SQ-16','acl local dst 127.0.0.0/8 169.254.0.0/16 ::1/128\nhttp_access deny local\n'+a+allow+d,a+allow+d);sq('SQ-17','tls_outgoing_options min-version=1.2','tls_outgoing_options flags=DONT_VERIFY_PEER');sq('SQ-18','tls_outgoing_options min-version=1.2','tls_outgoing_options min-version=1.0');sq('SQ-19','connect_timeout 60 seconds','connect_timeout 61 seconds');sq('SQ-20','forwarded_for delete','forwarded_for on')
cases.extend([('squid','SQ-11',a+allow+d,'PASS',True),('squid','SQ-11','http_access allow nonexistent\n'+d,'UNKNOWN',True)])
p='location / { proxy_pass http://backend; '; tls='listen 443 ssl; ssl_certificate cert.pem; ssl_certificate_key key.pem; '; upstream='location / { proxy_pass https://backend; '
ng('2.1.1','http { server { listen 80; } }','load_module modules/extra.so; http { server { listen 80; } }',False)
ng('2.4.1','listen 80;','listen 9999;');ng('2.4.2','listen 80; return 444;','listen 80; '+p+'}');ng('2.4.3','keepalive_timeout 10s;','keepalive_timeout 11s;');ng('2.4.4','send_timeout 10s;','send_timeout 0;');ng('2.5.1','server_tokens off;','server_tokens on;');ng('2.5.3',r'location ~ /\. { return 404; }',p+'}');ng('2.5.4',p+'proxy_hide_header X-Powered-By; }',p+'proxy_pass_header Server; }')
ng('3.1','http { log_format detail "$remote_addr $remote_user $time_iso8601 $request $status $http_user_agent"; access_log logs/a detail; server {} }','http { server { access_log off; } }',False);ng('3.2','access_log logs/a;','access_log off;');ng('3.3','error_log logs/e info;','error_log /dev/null info;');ng('3.4',p+'proxy_set_header X-Real-IP $remote_addr; proxy_set_header X-Forwarded-For $remote_addr; }',p+'}');ng('4.1.1','listen 80; return 301 https://$host$request_uri;','listen 80; '+p+'}');ng('4.1.2',tls,'listen 443 ssl;');ng('4.1.4',tls+'ssl_protocols TLSv1.3;',tls+'ssl_protocols TLSv1.2;');ng('4.1.7',tls+'ssl_stapling on;',tls+'ssl_stapling off;');ng('4.1.8',tls+'add_header Strict-Transport-Security "max-age=31536000" always;',tls);ng('4.1.9',upstream+'proxy_ssl_certificate cert; proxy_ssl_certificate_key key; }',upstream+'}');ng('4.1.10',upstream+'proxy_ssl_verify on; proxy_ssl_trusted_certificate ca; }',upstream+'proxy_ssl_verify off; }');ng('4.1.11',tls+'ssl_session_tickets on;',tls+'ssl_session_tickets off;');ng('5.1.1',p+'allow 192.0.2.0/24; deny all; }',p+'allow all; }');ng('5.1.2',p+'limit_except GET POST { deny all; } }',p+'}');ng('5.2.1','client_header_timeout 10s; client_body_timeout 10s; send_timeout 10s;','client_header_timeout 60s;');ng('5.2.2','client_max_body_size 10m;','client_max_body_size 11m;');cases.extend([('nginx','5.2.3','http { server { large_client_header_buffers 4 8k; } }','PASS',True),('nginx','5.2.3','http { server { large_client_header_buffers 4 64k; } }','UNKNOWN',True)]);ng('5.2.4','http { limit_conn_zone $binary_remote_addr zone=lab:10m; server { '+p+'limit_conn lab 10; } } }','http { server { '+p+'} } }',False);ng('5.2.5','http { limit_req_zone $binary_remote_addr zone=lab:10m rate=5r/s; server { '+p+'limit_req zone=lab; } } }','http { server { '+p+'} } }',False);ng('EXT-01',tls,'listen 80;');ng('EXT-02','autoindex off;','autoindex on;');ng('EXT-03','location /admin/ { auth_basic admin; auth_basic_user_file users; }','location /admin/ {}');ng('EXT-04','location /private/ { return 403; }',p+'}');ng('EXT-05','add_header X-Content-Type-Options nosniff always;','add_header X-Content-Type-Options wrong;');ng('EXT-06','server_tokens off; location / { server_tokens off; }','server_tokens off; location / { server_tokens on; }')
cases.extend([('nginx','4.1.5','http { server { '+tls+' } }','UNKNOWN',True),('nginx','4.1.5','http { server { listen 80; } }','N/A',True)])
# boundary / incomplete cases, independently specified
cases.extend([('squid','SQ-01',d,'UNKNOWN',False),('nginx','2.5.1','http { server { server_tokens off; } }','UNKNOWN',False),('nginx','2.5.1','http { server {} }','FAIL',True),('nginx','2.5.1','http { server_tokens off; server {} }','PASS',True),('nginx','4.1.10','http { server { '+p+'} } }','N/A',True),('squid','SQ-11','http_access deny all','PASS',True)])
# Adversarial cases: safe alternative or unsafe override, not mere presence.
cases.extend([
 ('nginx','2.4.1','http { server { } }','PASS',True),
 ('nginx','2.4.1','http { server { listen 127.0.0.1:80; } }','PASS',True),
 ('nginx','5.1.2','http { server { location / { proxy_pass http://backend; limit_except GET PUT { deny all; } } } }','FAIL',True),
 ('nginx','5.2.4','http { limit_conn_zone $binary_remote_addr zone=lab:10m; server { location / { proxy_pass http://backend; limit_conn_dry_run on; limit_conn lab 10; } } }','FAIL',True),
 ('nginx','5.2.5','http { limit_req_zone $binary_remote_addr zone=lab:10m rate=5r/s; server { location / { proxy_pass http://backend; limit_req_dry_run on; limit_req zone=lab; } } }','FAIL',True),
 ('nginx','3.4','http { server { location / { proxy_pass http://backend; proxy_set_header X-Real-IP $remote_addr; proxy_set_header X-Real-IP fake; proxy_set_header X-Forwarded-For $remote_addr; } } }','FAIL',True),
 ('squid','SQ-04', 'acl users proxy_auth REQUIRED\nhttp_access allow users\nhttp_access deny all\n','PASS',True),
 ('squid','SQ-05', 'acl users proxy_auth REQUIRED\nhttp_access allow users\nhttp_access deny all\n','PASS',True),
 ('nginx','4.1.2','http { server { listen 443 ssl; ssl_reject_handshake on; } }','N/A',True),
 ('nginx','4.1.4','http { server { location / { proxy_pass $backend; } } }','UNKNOWN',True),
])
# Second set of manually specified listener cases.
cases.extend([
 ('nginx','2.4.2','http { server { listen 127.0.0.1:8080; return 444; } }','PASS',True),
 ('nginx','2.4.2','http { server { listen 127.0.0.1:8080; location / { proxy_pass http://backend; } } }','FAIL',True),
 ('nginx','2.4.2','http { server { listen 443 ssl; ssl_reject_handshake on; return 444; } }','PASS',True),
 ('nginx','2.4.2','http { server { listen 443 ssl; return 444; } }','FAIL',True),
 ('nginx','2.4.2','http { server { listen 80; return 444; } server { listen 127.0.0.1:80; return 444; } }','UNKNOWN',True),
 ('nginx','2.4.2','http { server { listen 80; return 301 https://$host$request_uri; } server { listen 80 default_server; return 444; } }','PASS',True),
 ('nginx','5.2.3','http { server { large_client_header_buffers 4 8192; } }','PASS',True),
])
def run():
 out=[]
 for i,(v,k,t,w,full) in enumerate(cases):
  ds=list(flatten((squid if v=='squid' else nginx)(t,'oracle.conf')));ir=dict(device={'vendor':v},directives=ds,context_complete=full,issues=[],reference_dependencies=[],classification_diagnostics=[])
  actual=next(x for x in audit(ir) if x['id']==k);out.append(dict(case=i+1,vendor=v,rule=k,config=t,expected=w,actual=actual['status'],reason=actual['reason'],match=w==actual['status']))
 covered={x['rule'] for x in out};target={x['id'] for x in CAT}-MANUAL;assert covered==target,(target-covered,covered-target)
 report=dict(cases=len(out),covered=len(covered),matches=sum(x['match'] for x in out),mismatches=[x for x in out if not x['match']],results=out)
 path=Path(sys.argv[1]) if len(sys.argv)>1 else Path('benchmark_report.json');path.write_text(json.dumps(report,indent=2));print(json.dumps({k:v for k,v in report.items() if k!='results'},indent=2)); return 0 if not report['mismatches'] else 1
if __name__=='__main__':sys.exit(run())
