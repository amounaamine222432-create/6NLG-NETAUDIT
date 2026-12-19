import crypto_check as c
from parse_normalize_proxy_v3 import nginx,flatten
from foundations import NginxEffective
import benchmark
c.install()
cases=[('listen 443 ssl; ssl_protocols TLSv1.3;', 'PASS',True),('listen 443 ssl; ssl_protocols TLSv1.2 TLSv1.3;', 'FAIL',True),('listen 443 ssl; ssl_protocols TLSv1.3; ssl_prefer_server_ciphers on;', 'FAIL',True),('listen 443 ssl; ssl_protocols TLSv1.3;', 'UNKNOWN',False),('listen 443 ssl;', 'UNKNOWN',True),('listen 80;', 'N/A',True),('location / { proxy_pass https://backend; proxy_ssl_protocols TLSv1.3; }','PASS',True),('location / { proxy_pass https://backend; proxy_ssl_protocols TLSv1.2; }','FAIL',True),('location / { proxy_pass $backend; }','UNKNOWN',True),('listen 443 ssl; ssl_protocols TLSv1.3; ssl_conf_command Ciphersuites TLS_AES_128_GCM_SHA256;','UNKNOWN',True)]
for t,expected,full in cases:
    benchmark.cases.append(('nginx','4.1.5','http { server { '+t+' } }',expected,full))
raise SystemExit(benchmark.run())
