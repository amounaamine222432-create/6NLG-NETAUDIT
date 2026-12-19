#!/usr/bin/env python3
"""V5 semantic enrichment. Requires normalize_proxy_v4.py alongside this file."""
import argparse, json
from collections import Counter
from pathlib import Path
from normalize_proxy_v4 import enrich as enrich_v4

EXTRA = {
 'squid': {
 'structure':'include', 'resource_limits':'shutdown_lifetime request_timeout redirect_children redirector_children',
 'runtime':'coredump_dir', 'access_control':'icp_access htcp_access adaptation_access',
 'listeners':'icp_port htcp_port', 'adaptation':'icap_enable icap_preview_enable icap_preview_size icap_service adaptation_access redirect_program redirect_children',
 'privacy':'icap_send_client_ip', 'logging':'debug_options', 'upstreams':'hierarchy_stoplist',
 'cache':'range_offset_limit quick_abort_min',
 },
 'nginx': {
 'structure':'include events http stream mail', 'tls':'ssl ssl_session_tickets ssl_reject_handshake',
 'network':'resolver resolver_timeout tcp_nopush tcp_nodelay', 'logging':'log_not_found',
 'cache':'expires', 'routing':'proxy_redirect if set', 'protocol':'http2 proxy_http_version',
 'resource_limits':'proxy_buffering proxy_request_buffering proxy_headers_hash_max_size proxy_headers_hash_bucket_size types_hash_max_size multi_accept',
 'content':'charset default_type sendfile gzip gzip_disable gzip_vary gzip_proxied gzip_comp_level gzip_min_length gzip_types echo',
 'runtime':'user load_module pid use', 'authentication':'auth_request_set',
 }}

def classify(vendor,d):
    name=d['name']; ctx=[c.split(' ',1)[0] for c in d['context']]; block=d['is_block']; g=set()
    if vendor=='nginx':
        # Entries are data, not directives of the same name elsewhere.
        if ctx and ctx[-1]=='map': return {'variable_mapping'} if not block else set()
        if ctx and ctx[-1]=='types': return {'mime_types'} if not block else set()
        if name=='map' and block: return {'variable_mapping','structure'}
        if name=='types' and block: return {'mime_types','structure'}
        if name=='server' and block:
            if ctx and ctx[-1] in ('http','stream','mail'): return {'virtual_hosts','structure'}
            if not ctx: return {'structure'} # fragment; parent unknown
        if name in ('location','upstream','if','limit_except') and block: g.add('structure')
        # V5.1: known HTTP directives; retain diagnostics for unexpected shapes.
        if ctx and ctx[0]=='http' and all(c in ('http','server','location') for c in ctx) and not block and len(d['args'])==1:
            import re
            if name in ('client_body_buffer_size','client_header_buffer_size') and re.fullmatch(r'[0-9]+[kKmMgG]?',d['args'][0]):
                if name=='client_body_buffer_size' or ctx[-1] in ('http','server'): g.add('resource_limits')
            if name=='autoindex' and d['args'][0] in ('on','off'): g.add('content')
    for group,names in EXTRA[vendor].items():
        if name in names.split(): g.add(group)
    return g

def enrich(ir):
    new=enrich_v4(ir); ds=new['directives']; vendor=new['device']['vendor']; groups=new['groups']
    additions={}
    for i,d in enumerate(ds):
        for g in classify(vendor,d): additions.setdefault(g,set()).add(i)
    for g,indices in additions.items():
        old=groups.get(g,[]); groups[g]=[d for i,d in enumerate(ds) if i in indices or d in old]
    # Preserve raw evidence, separate contextual data from suspicious directive tokens.
    new['unclassified_directives']=[d for d in ds if not any(d in v for v in groups.values())]
    new['classification_diagnostics']=[{'name':d['name'],'source':d['source'],'line':d['line'],'context':d['context'],'reason':'SUSPECT_TOKEN' if not d['name'] or d['name'].endswith(':') else 'UNMAPPED_DIRECTIVE'} for d in new['unclassified_directives']]
    new['normalization_version']='5.1'; new['schema_version']='1.2'
    return new

def main():
    p=argparse.ArgumentParser(); p.add_argument('--root',type=Path,default=Path.cwd()); a=p.parse_args(); root=a.root.resolve(); out=root/'output/ir_v5'
    paths=sorted((root/'output/ir').glob('*/*.json'))+sorted((root/'output/manual_tests').glob('*/ir.json'))
    for suite in ('benchmark_proxy_10','final_proxy_2'):
        paths+=sorted((root/'output'/suite).glob('*/ir_v3.json'))
    if not paths: raise SystemExit('No V3 IR found')
    counts=Counter(); before=Counter(); after=Counter(); diagnostics=[]; groups=Counter(); total=0; classified=0
    for path in paths:
        old=json.loads(path.read_text()); v4=enrich_v4(old); new=enrich(old)
        for k in ('directives','includes','issues','reference_dependencies','ordered_access_rules'):
            assert old.get(k)==new.get(k), (path,k)
        assert v4['semantic_contexts']==new['semantic_contexts'],path
        for g,items in v4['groups'].items(): assert all(d in new['groups'][g] for d in items),(path,g)
        dest=out/path.relative_to(root/'output'); dest.parent.mkdir(parents=True,exist_ok=True); dest.write_text(json.dumps(new,indent=2,ensure_ascii=False)+'\n')
        vendor=old['device']['vendor']; counts[vendor]+=1; total+=len(old['directives']); classified+=len(old['directives'])-len(new['unclassified_directives'])
        before.update(d['name'] for d in v4['unclassified_directives']); after.update(d['name'] for d in new['unclassified_directives']); groups.update({vendor+':'+g:len(v) for g,v in new['groups'].items()})
        diagnostics.extend(dict(ir=str(path.relative_to(root)),**d) for d in new['classification_diagnostics'])
    report=dict(processed=sum(counts.values()),by_vendor=dict(counts),nodes=total,classified=classified,unclassified_before=sum(before.values()),unclassified_after=sum(after.values()),unclassified_names=dict(after),group_occurrences=dict(groups),diagnostics=diagnostics,native_validation='NOT_RUN')
    dest=root/'reports/normalization_v5.json'; dest.parent.mkdir(exist_ok=True); dest.write_text(json.dumps(report,indent=2,ensure_ascii=False)+'\n'); print(json.dumps({k:v for k,v in report.items() if k not in ('diagnostics','group_occurrences')},indent=2))
if __name__=='__main__': main()
