#!/usr/bin/env python3
"""Offline structural parser and IR builder; does not execute configurations."""
import argparse, json, shlex, re, hashlib, glob, fnmatch
from pathlib import Path
from collections import Counter

def node(name,args,line,source,children=None):
    return dict(name=name,args=args,line=line,source=source,children=children)

def squid(text,source):
    out=[]; buf=''; start=1
    for line,s in enumerate(text.splitlines(),1):
        if not buf: start=line
        if s.rstrip().endswith('\\'):
            buf+=s.rstrip()[:-1]+' '; continue
        words=shlex.split(buf+s,comments=True,posix=True); buf=''
        if words: out.append(node(words[0],words[1:],start,source))
    if buf: raise ValueError('unfinished continuation')
    return out

def nginx(text,source):
    # Preserve quoted tokens, escaped characters and ${variable} expressions.
    root=[]; stack=[root]; words=[]; word=''; start=1; line=1; active=False; i=0; quote=None
    def flush():
        nonlocal word,active
        if active: words.append(word); word=''; active=False
    while i<len(text):
        c=text[i]
        if c=='\\':
            if i+1==len(text): raise ValueError('trailing escape')
            if not words and not active: start=line
            word+=text[i:i+2]; active=True; line+=int(text[i+1]=='\n'); i+=2; continue
        if quote:
            if c==quote: quote=None
            else: word+=c
        elif c in "\"'":
            if not words and not active: start=line
            quote=c; active=True
        elif c=='#':
            flush(); j=text.find('\n',i); i=len(text) if j<0 else j; continue
        elif text.startswith('${',i):
            j=text.find('}',i+2)
            if j<0: raise ValueError('unfinished variable')
            if not words and not active: start=line
            word+=text[i:j+1]; active=True; i=j+1; continue
        elif c.isspace(): flush()
        elif c in ';{}':
            flush()
            if c=='}':
                if words or len(stack)==1: raise ValueError(f'unexpected }} at {line}')
                stack.pop()
            else:
                if not words: raise ValueError(f'empty directive at {line}')
                n=node(words[0],words[1:],start,source,[] if c=='{' else None); stack[-1].append(n); words.clear()
                if c=='{': stack.append(n['children'])
        else:
            if not words and not active: start=line
            word+=c; active=True
        if c=='\n': line+=1
        i+=1
    if quote or active or words or len(stack)!=1: raise ValueError('unfinished directive or block')
    return root

def flatten(nodes,context=()):
    for n in nodes:
        yield {k:v for k,v in n.items() if k!='children'} | {'context':list(context),'is_block':n['children'] is not None}
        if n['children'] is not None: yield from flatten(n['children'],context+(f"{n['name']} {' '.join(n['args'])}@{n['source']}:{n['line']}",))

GROUPS={'listeners':{'http_port','https_port','listen'},'access_control':{'acl','http_access','allow','deny','satisfy','limit_except'},'authentication':{'auth_param','auth_basic','auth_basic_user_file'},'tls':{'ssl_protocols','ssl_ciphers','ssl_certificate','ssl_certificate_key','ssl_bump','tls_outgoing_options','proxy_ssl_verify','proxy_ssl_protocols'},'logging':{'access_log','error_log','cache_log','logfile_rotate','log_format'},'upstreams':{'upstream','proxy_pass','cache_peer','never_direct','always_direct'},'security_headers':{'add_header','proxy_set_header','server_tokens'},'resource_limits':{'limit_req','limit_req_zone','limit_conn','limit_conn_zone','client_max_body_size','request_header_max_size','connect_timeout','proxy_connect_timeout','cache_mem','maximum_object_size'}}

def process(path,vendor,root,kind,source_path=None):
    parser=squid if vendor=='squid' else nginx
    issues=[]; includes=[]; files=[]
    original=(root/source_path).resolve() if source_path else path.resolve()
    repo=(root.joinpath(*Path(source_path).parts[:3])).resolve() if source_path else path.parent.resolve()
    if not repo.is_relative_to(root): raise ValueError('invalid repository')
    def safe(p):
        return p.is_file() and p.resolve().is_relative_to(repo) and '.git' not in p.relative_to(repo).parts
    repo_files=[p for p in repo.rglob('*') if safe(p)] if repo.exists() else []
    def resolve(arg,current):
        if '$' in arg or '..' in Path(arg).parts: return [],'dynamic_or_parent_path'
        absolute=Path(arg).is_absolute()
        prefixes=('/etc/nginx/', '/usr/local/nginx/conf/') if vendor=='nginx' else ('/etc/squid/', '/etc/squid3/')
        patterns=[arg[len(prefix):] for prefix in prefixes if arg.startswith(prefix)] if absolute else [arg]
        if not patterns and arg != '/etc/letsencrypt/options-ssl-nginx.conf': return [],'external_absolute_path'
        # Native prefix is not always known for public repositories. Prefer a unique
        # configuration-tree mapping; report ambiguous alternatives rather than guessing.
        for pattern in patterns:
            bases=[path.parent] if kind=='synthetic' else ([original.parent,current.parent,repo] if not absolute else [original.parent,repo])
            if kind=='synthetic' or not absolute:
                for base in dict.fromkeys(bases):
                    matches=sorted({m.resolve() for m in base.glob(pattern) if m.is_relative_to(repo) and safe(m)})
                    if matches: return matches,'relative'
            groups={}
            parts=Path(pattern).parts
            for m in repo_files:
                rel=m.relative_to(repo)
                if len(rel.parts)<len(parts): continue
                tail='/'.join(rel.parts[-len(parts):])
                if fnmatch.fnmatchcase(tail,pattern):
                    prefix=rel.parts[:-len(parts)]
                    groups.setdefault(prefix,[]).append(m.resolve())
            if len(groups)==1: return sorted(set(next(iter(groups.values())))),'repository_suffix_mapping'
            if len(groups)>1: return [],'ambiguous_mapping'
        # Explicit reference fallback, never assumed to be the original deployment.
        refs={'mime.types':'mime.types','/etc/nginx/mime.types':'mime.types','/usr/local/nginx/conf/mime.types':'mime.types','/etc/letsencrypt/options-ssl-nginx.conf':'options-ssl-nginx.conf'}
        if vendor=='nginx' and kind!='synthetic' and arg in refs:
            refroot=(root/'references'/'proxy_dependencies').resolve()
            ref=refroot/refs[arg]
            if refroot.is_relative_to(root) and ref.is_file() and ref.resolve().is_relative_to(refroot):
                return [ref.resolve()],'reference_fallback_not_original'
        return [],'missing_in_repository'
    def load(p,base,ancestors):
        p=p.resolve(); rel=str(p.relative_to(root)); files.append(rel)
        tree=parser(p.read_text(encoding='utf-8'),rel)
        def expand(nodes):
            result=[]
            for n in nodes:
                result.append(n)
                if n['children'] is not None: n['children']=expand(n['children'])
                if n['name']=='include':
                    for arg in n['args']:
                        record={'source':rel,'line':n['line'],'pattern':arg,'resolved':[]}; includes.append(record)
                        current=original if p==path.resolve() else p
                        matches,method=resolve(arg,current); record['method']=method
                        if not matches: issues.append(f'{method}: {arg}'); continue
                        for m in matches:
                            if m in ancestors+(p,original):
                                issues.append('cyclic include: '+arg); record['error']='cycle'; continue
                            try:
                                expanded=load(m,base,ancestors+(p,))
                            except (ValueError,OSError) as e:
                                issues.append(f'include parse error: {arg}: {e}'); record['error']=str(e); continue
                            record['resolved'].append(str(m.relative_to(root))); result.extend(expanded)
            return result
        return expand(tree)
    ast=load(path,path.parent,()); flat=list(flatten(ast)); ir={'schema_version':'1.0','device':{'vendor':vendor,'category':'proxy','type':'forward' if vendor=='squid' else 'reverse'},'kind':kind,'source':str(path.relative_to(root)),'original_source':source_path,'files':files,'includes':includes,'issues':issues,'reference_dependencies':[i for i in includes if i['method']=='reference_fallback_not_original'],'context_complete':kind=='synthetic' and not issues,'native_validation':'NOT_RUN','directives':flat,'groups':{k:[n for n in flat if n['name'] in names] for k,names in GROUPS.items()}}
    if vendor=='squid': ir['ordered_access_rules']=[n for n in flat if n['name']=='http_access']
    return ast,ir

def dump(p,data):
    p.parent.mkdir(parents=True,exist_ok=True); p.write_text(json.dumps(data,indent=2,ensure_ascii=False)+'\n',encoding='utf-8')

def main():
    ap=argparse.ArgumentParser(); ap.add_argument('--root',type=Path,default=Path.cwd()); args=ap.parse_args(); root=args.root.resolve(); jobs=[]
    for r in json.loads((root/'metadata/synthetic_manifest.json').read_text()): jobs.append((r['id'],r['vendor'],r['config'],'synthetic',None))
    seen=set()
    inventory=root/'metadata/proxy_inventory.json'
    if inventory.exists():
        for r in json.loads(inventory.read_text()):
            key=(r['vendor'],r['sha256'])
            if r['kind']=='template' or key in seen: continue
            seen.add(key); jobs.append(('RAW-'+r['sha256'][:16],r['vendor'],r['output'],r['kind'],r['source']))
    results=[]; counts=Counter(); coverage={'squid':Counter(),'nginx':Counter()}
    for ident,vendor,rel,kind,original in jobs:
        row={'id':ident,'vendor':vendor,'kind':kind,'source':rel}
        try:
            ast,ir=process(root/rel,vendor,root,kind,original); dump(root/'output/parsing'/vendor/(ident+'.json'),ast); dump(root/'output/ir'/vendor/(ident+'.json'),ir)
            row.update(status='PARSED',directives=len(ir['directives']),issues=ir['issues']); coverage[vendor].update(n['name'] for n in ir['directives'])
        except Exception as e: row.update(status='ERROR',error=str(e))
        counts[f'{vendor}:{kind}:{row["status"]}']+=1; results.append(row)
    report={'total':len(jobs),'parsed':sum(r['status']=='PARSED' for r in results),'errors':sum(r['status']=='ERROR' for r in results),'with_unresolved_includes':sum(bool(r.get('issues')) for r in results),'by_category':dict(counts),'directive_coverage':{v:dict(c) for v,c in coverage.items()},'results':results,'native_validation':'NOT_RUN'}
    dump(root/'reports/parsing_normalization.json',report);
    details=[]
    for row in results:
        if row['status']!='PARSED': continue
        ir=json.loads((root/'output/ir'/row['vendor']/(row['id']+'.json')).read_text())
        for inc in ir['includes']: details.append({'id':row['id'],'vendor':row['vendor'],**inc})
    dump(root/'reports/includes_resolution.json',{'total':len(details),'resolved':sum(bool(i['resolved']) and not i.get('error') for i in details),'unresolved':[i for i in details if not i['resolved'] or i.get('error')],'reference_fallbacks':[i for i in details if i['method']=='reference_fallback_not_original' and i['resolved'] and not i.get('error')],'details':details}); print(json.dumps({k:v for k,v in report.items() if k not in ('results','directive_coverage')},indent=2))
if __name__=='__main__': main()
