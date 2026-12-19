"""CIS 4.1.5 pages 100-102: strict TLS1.3 configuration subcheck, not runtime proof."""
from pathlib import Path
import sys,json,argparse
from collections import Counter
sys.path.insert(0,str(Path(__file__).resolve().parent.parent/'proxy_audit_validation'))
import audit as base

def check(ir,m):
    full=base.complete(ir) and not m.fragment_contexts
    if not full: return base.res('UNKNOWN','INCOMPLETE_TLS_CONTEXT')
    ds=ir['directives']; scopes=[]; uncertain=False
    for c in m.contexts:
        if not c: continue
        typ=m.labels[c][-1].split(' ',1)[0]
        rows=m.by[c]
        if typ=='server':
            if any(d['name']=='listen' and set(d['args'])&{'ssl','quic'} for d in rows): scopes.append((c,'ssl_protocols'))
            if any(d['name']=='ssl' for d in rows): uncertain=True
        for d in rows:
            if d['name']=='proxy_pass' and d['args']:
                if d['args'][0].startswith('https://'): scopes.append((c,'proxy_ssl_protocols'))
                elif not d['args'][0].startswith('http://'): uncertain=True
            if d['name'] in ('grpc_pass','fastcgi_pass','uwsgi_pass','scgi_pass'): uncertain=True
    if any(d['name'] in ('ssl_conf_command','proxy_ssl_conf_command','stream','mail','load_module') for d in ds): uncertain=True
    if not scopes: return base.res('UNKNOWN' if uncertain else 'N/A','UNRESOLVED_TLS_SCOPE' if uncertain else 'NO_TLS_SCOPE')
    checks=[]
    for c,param in scopes:
        v=m.resolve(c,param); status='UNKNOWN'
        if v['status'] in ('EXPLICIT','INHERITED') and v['values'] and len(v['values'])==1:
            vals=v['values'][0]
            if vals and all(x in ('SSLv2','SSLv3','TLSv1','TLSv1.1','TLSv1.2','TLSv1.3') for x in vals):
                status='PASS' if vals==['TLSv1.3'] else 'FAIL'
        checks.append(dict(context=m.labels[c],parameter=param,status=status,resolution=v))
        if param=='ssl_protocols':
            v=m.resolve(c,'ssl_prefer_server_ciphers'); status='UNKNOWN'
            if v['status'] in ('EXPLICIT','INHERITED','DEFAULT'):
                if v['values']==[['off']]: status='PASS'
                elif v['values']==[['on']]: status='FAIL'
            checks.append(dict(context=m.labels[c],parameter='ssl_prefer_server_ciphers',status=status,resolution=v))
    # Strict configured baseline; socket/runtime negotiation remains separate.
    statuses={x['status'] for x in checks}
    verdict='UNKNOWN' if uncertain else 'FAIL' if 'FAIL' in statuses else 'UNKNOWN' if 'UNKNOWN' in statuses else 'PASS'
    return base.res(verdict,'CIS_4_1_5_STRICT_CONFIGURED_TLS_BASELINE' if not uncertain else 'UNMODELLED_TLS_OVERRIDE_OR_SCOPE',contexts=checks,runtime_validation='PENDING',semantic_scope='Explicit/inherited TLS 1.3 only and frontend preference off; no assertion of negotiated suites or library version')

def install():
    old=base.nginx
    def wrapped(ir,k,m): return check(ir,m) if k=='4.1.5' else old(ir,k,m)
    base.nginx=wrapped

def main():
    p=argparse.ArgumentParser();p.add_argument('--root',type=Path,default=Path.cwd());a=p.parse_args();src=a.root/'output/ir_validation';out=a.root/'output/audit_crypto_final';out.mkdir(parents=True,exist_ok=True);install();counts=Counter();by=Counter();n=0
    for f in sorted(src.rglob('*.json')):
        ir=json.loads(f.read_text()); rr=base.audit(ir);n+=1;counts.update(r['status'] for r in rr);by.update((r['id'],r['status']) for r in rr);dest=out/f.relative_to(src);dest.parent.mkdir(parents=True,exist_ok=True);dest.write_text(json.dumps({'source':ir['source'],'results':rr},ensure_ascii=False,indent=2))
    if not n:raise SystemExit('Missing output/ir_validation')
    report={'processed':n,'counts':dict(counts),'by_rule':{r['id']:{s:v for (k,s),v in by.items() if k==r['id']} for r in base.CAT},'runtime_crypto_validation':'PENDING'};(out/'report.json').write_text(json.dumps(report,indent=2));print(json.dumps({'processed':n,'counts':dict(counts),'CIS_4.1.5':report['by_rule']['4.1.5']},indent=2))
if __name__=='__main__':main()
