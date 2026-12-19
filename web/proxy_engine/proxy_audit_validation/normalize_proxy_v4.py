#!/usr/bin/env python3
"""Semantic enrichment of V3 IR, preserving original evidence and groups."""
import argparse, json
from pathlib import Path
from collections import Counter

EXTRA={
 'squid':{
 'privacy': 'forwarded_for follow_x_forwarded_for request_header_access reply_header_access via',
 'cache':'cache cache_mem maximum_object_size minimum_object_size cache_dir cache_store_log refresh_pattern maximum_object_size_in_memory',
 'resource_limits':'request_body_max_size reply_body_max_size read_timeout client_lifetime persistent_request_timeout',
 'tls':'sslproxy_cert_error sslproxy_flags tls_outgoing_options sslcrtd_program sslcrtd_children',
 'authentication':'authenticate_ttl authenticate_ip_ttl external_acl_type',
 'upstreams':'cache_peer_access cache_peer_domain prefer_direct nonhierarchical_direct',
 'identity':'visible_hostname unique_hostname',
 'logging':'logformat log_access buffered_logs',
 },
 'nginx':{
 'tls':'proxy_ssl_trusted_certificate proxy_ssl_server_name proxy_ssl_name proxy_ssl_ciphers proxy_ssl_verify_depth proxy_ssl_certificate proxy_ssl_certificate_key proxy_ssl_session_reuse ssl_session_cache ssl_session_timeout ssl_prefer_server_ciphers ssl_dhparam ssl_ecdh_curve ssl_stapling ssl_stapling_verify ssl_trusted_certificate',
 'upstreams':'least_conn ip_hash hash random keepalive keepalive_requests keepalive_timeout zone',
 'resource_limits':'worker_connections worker_processes worker_rlimit_nofile proxy_read_timeout proxy_send_timeout client_body_timeout client_header_timeout send_timeout keepalive_timeout large_client_header_buffers',
 'virtual_hosts':'server_name', 'routing':'location return rewrite try_files error_page root alias index',
 'cache':'proxy_cache proxy_cache_path proxy_cache_valid proxy_cache_key proxy_cache_bypass proxy_no_cache',
 'privacy':'proxy_hide_header proxy_pass_header',
 'security_headers':'add_header_inherit proxy_hide_header',
 'access_control':'auth_request internal',
 }}
# Only directives with simple nearest-level inheritance in these contexts.
SCALARS='server_tokens access_log error_log ssl_protocols proxy_ssl_verify proxy_ssl_trusted_certificate proxy_ssl_server_name proxy_ssl_name proxy_ssl_protocols proxy_connect_timeout proxy_read_timeout proxy_send_timeout client_max_body_size auth_basic auth_basic_user_file'.split()
# access_log/error_log can have multiple declarations at a level: retain all.
LISTS=[('add_header',),('proxy_set_header',),('allow','deny'),('limit_req',),('limit_conn',)]

def enrich(ir):
    vendor=ir['device']['vendor']; ds=ir['directives']; groups={k:list(v) for k,v in ir['groups'].items()}
    for group,names in EXTRA[vendor].items():
        groups[group]=[d for d in ds if d in groups.get(group,[]) or d['name'] in names.split()]
    if vendor=='nginx':
        for group in ('upstreams','virtual_hosts','routing'):
            prev=groups.get(group,[])
            groups[group]=[d for d in ds if d in prev or (group=='upstreams' and d['name']=='server' and not d['is_block'] and any(c.startswith('upstream ') for c in d['context'])) or (group=='virtual_hosts' and d['name']=='server' and d['is_block'] and len(d['context'])==1 and d['context'][0].startswith('http '))]
        # Upstream balancing directives only within upstreams (except existing V3 groups).
        groups['upstreams']=[d for d in groups['upstreams'] if d['name'] not in ('least_conn','ip_hash','hash','random','keepalive','keepalive_requests','keepalive_timeout','zone') or any(c.startswith('upstream ') for c in d['context'])]
    ir=dict(ir); ir['groups']=groups; ir['schema_version']='1.1'; ir['normalization_version']='4.0'
    ir['unclassified_directives']=[d for d in ds if not any(d in v for v in groups.values())]
    ir['semantic_contexts']=[]
    if vendor=='nginx':
        by= {}
        for d in ds: by.setdefault(tuple(d['context']),[]).append(d)
        for d in ds:
            if not d['is_block'] or d['name'] not in ('http','server','location'): continue
            ctx=tuple(d['context'])+(f"{d['name']} {' '.join(d['args'])}@{d['source']}:{d['line']}",)
            types=[c.split(' ',1)[0] for c in ctx]
            if types[0]!='http' or any(x not in ('http','server','location') for x in types): continue
            effective={}
            for family in [(x,) for x in SCALARS]+LISTS:
                # TLS frontend ssl_protocols is not evaluated at location level.
                if family==('ssl_protocols',) and d['name']=='location': continue
                # New NGINX add_header inheritance modes require separate evaluation.
                unsupported=family==('add_header',) and any(x['name']=='add_header_inherit' for x in ds)
                for i in range(len(ctx),0,-1):
                    matches=[x for x in by.get(ctx[:i],[]) if x['name'] in family and not x['is_block']]
                    if matches: break
                else: matches=[]; i=0
                uncertain=bool(ir.get('issues') or ir.get('reference_dependencies') or not ir.get('context_complete') or unsupported)
                effective['|'.join(family)]={'status':'UNKNOWN' if uncertain else ('EXPLICIT' if matches and i==len(ctx) else 'INHERITED' if matches else 'UNSPECIFIED'), 'directives':matches,'origin_context':list(ctx[:i]) if matches else None}
            ir['semantic_contexts'].append({'context':list(ctx),'kind':d['name'],'effective':effective})
    return ir

def main():
    p=argparse.ArgumentParser(); p.add_argument('--root',type=Path,default=Path.cwd()); a=p.parse_args(); root=a.root.resolve()
    out=root/'output/ir_v4'; counts=Counter(); groups=Counter(); unknown=Counter()
    paths=list((root/'output/ir').glob('*/*.json'))+list((root/'output/manual_tests').glob('*/ir.json'))
    if not paths: raise SystemExit('No V3 IR found')
    for path in paths:
        old=json.loads(path.read_text()); new=enrich(old)
        assert old['directives']==new['directives'] and old['includes']==new['includes']
        dest=out/path.relative_to(root/'output'); dest.parent.mkdir(parents=True,exist_ok=True); dest.write_text(json.dumps(new,indent=2,ensure_ascii=False)+'\n')
        counts[old['device']['vendor']]+=1; groups.update({old['device']['vendor']+':'+k:len(v) for k,v in new['groups'].items()}); unknown.update(d['name'] for d in new['unclassified_directives'])
    report={'processed':sum(counts.values()),'by_vendor':dict(counts),'group_occurrences':dict(groups),'unclassified_names':dict(unknown),'native_validation':'NOT_RUN'}
    dest=root/'reports/normalization_v4.json'; dest.parent.mkdir(exist_ok=True); dest.write_text(json.dumps(report,indent=2)+'\n'); print(json.dumps(report,indent=2))
if __name__=='__main__': main()
