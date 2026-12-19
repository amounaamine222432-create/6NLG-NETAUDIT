"""Conservative static foundations; not a complete Squid/NGINX emulator."""
import ipaddress
from collections import defaultdict

T,F,U=True,False,None

def any3(vals):
    vals=list(vals); return T if T in vals else U if U in vals else F

def all3(vals):
    vals=list(vals); return F if F in vals else U if U in vals else T

def complete(ir):
    return bool(ir.get('context_complete') and not ir.get('issues') and not ir.get('reference_dependencies') and not ir.get('classification_diagnostics'))

def evidence(d):
    return {k:d[k] for k in ('name','args','source','line','context')}

def ip_match(value, token):
    if value is None: return U
    try:
        ip=ipaddress.ip_address(value)
        if '-' in token:
            a,b=map(ipaddress.ip_address,token.split('-',1)); return ip.version==a.version==b.version and int(a)<=int(ip)<=int(b)
        net=ipaddress.ip_network(token,strict=False); return ip.version==net.version and ip in net
    except ValueError: return U

def port_match(value,token):
    if value is None:return U
    try:
        a,*b=map(int,token.split('-')); end=b[0] if b else a
        if len(b)>1 or not 0<=a<=end<=65535:return U
        return a<=int(value)<=end
    except (ValueError,TypeError):return U

class SquidACL:
    def __init__(self,ir):
        self.ir=ir; self.defs=defaultdict(list); self.rules=[]
        for d in ir['directives']:
            if d['name']=='acl' and len(d['args'])>=3:self.defs[d['args'][0]].append(d)
            if d['name']=='http_access':self.rules.append(d)
    def match(self,name,request):
        neg=name.startswith('!'); key=name[1:] if neg else name
        defs=self.defs.get(key,[])
        if key=='all' and not defs: result=T
        elif not defs or len({d['args'][1] for d in defs})!=1:result=U
        else:
            typ=defs[0]['args'][1]; tokens=[v for d in defs for v in d['args'][2:]]
            # External value lists and unsupported ACL options are not guessed.
            if any(v.startswith(('-', '/')) for v in tokens): result=U
            elif typ in ('src','dst'):
                # dst requires a supplied resolved destination, not DNS inference.
                result=any3(ip_match(request.get(typ),v) for v in tokens)
            elif typ=='port':result=any3(port_match(request.get('port'),v) for v in tokens)
            elif typ=='method':result=U if request.get('method') is None else request['method'] in tokens
            elif typ=='dstdomain':
                host=request.get('host'); result=U
                if host and not request.get('host_is_ip',False):
                    try:ipaddress.ip_address(host)
                    except ValueError:
                        host=host.lower().rstrip('.')
                        result=any3((host==v.lower().lstrip('.').rstrip('.') or (v.startswith('.') and host.endswith(v.lower().rstrip('.')))) if v and not any(c in v for c in '* /') else U for v in tokens)
            elif typ=='proxy_auth':
                # Authentication challenges/runtime state are outside this abstract decision model.
                authenticated=request.get('authenticated'); user=request.get('user')
                result=U if authenticated is not True else (T if 'REQUIRED' in tokens else U if user is None else user in tokens)
            else:result=U
        return (not result if neg and result is not U else result)
    def evaluate(self,request):
        if not complete(self.ir):return {'decision':'UNKNOWN','reason':'INCOMPLETE_CONTEXT','trace':[]}
        possibilities=set(); trace=[]; reachable=True; last=None
        for d in self.rules:
            args=d['args']; action=args[0] if args else None
            if action not in ('allow','deny') or len(args)<2:return {'decision':'UNKNOWN','reason':'INVALID_ACCESS_RULE','trace':trace}
            last=action
            if not reachable:break
            match=all3(self.match(x,request) for x in args[1:]);trace.append({'rule':evidence(d),'match':match})
            if match is not F:possibilities.add(action.upper())
            if match is T:reachable=False;break
        if reachable:possibilities.add('ALLOW' if last=='deny' else 'DENY')
        return {'decision':next(iter(possibilities)) if len(possibilities)==1 else 'UNKNOWN','reason':'ABSTRACT_ACL_DECISION' if len(possibilities)==1 else 'UNRESOLVED_ACL_BRANCH','trace':trace}

SCALARS=set('server_tokens autoindex client_max_body_size auth_basic auth_basic_user_file proxy_ssl_verify proxy_ssl_server_name proxy_ssl_name proxy_ssl_trusted_certificate proxy_connect_timeout proxy_read_timeout proxy_send_timeout client_body_timeout client_header_timeout send_timeout'.split())
FAMILIES={'access_log':{'access_log'},'error_log':{'error_log'},'add_header':{'add_header'},'proxy_set_header':{'proxy_set_header'},'allow|deny':{'allow','deny'},'limit_req':{'limit_req'},'limit_conn':{'limit_conn'}}
# Stable HTTP module defaults; no assumptions on TLS versions, paths or build-dependent values.
DEFAULTS={'server_tokens':['on'],'autoindex':['off'],'client_max_body_size':['1m'],'auth_basic':['off'],'proxy_ssl_verify':['off'],'proxy_ssl_server_name':['off'],'proxy_connect_timeout':['60s'],'proxy_read_timeout':['60s'],'proxy_send_timeout':['60s'],'client_body_timeout':['60s'],'client_header_timeout':['60s'],'send_timeout':['60s']}

def context_key(d):return tuple(d['context'])+(f"{d['name']} {' '.join(d['args'])}@{d['source']}:{d['line']}",)

class NginxEffective:
    def __init__(self,ir):
        self.ir=ir; self.by=defaultdict(list); self.contexts=[]; self.labels={}; self.aliases=defaultdict(list); self.structure_ok=True; stack=[]; raw=[]
        # The flattened IR is preorder. Node indices distinguish same-line sibling blocks.
        for idx,d in enumerate(ir['directives']):
            depth=len(d['context']); stack=stack[:depth];raw=raw[:depth]
            if len(stack)!=depth or tuple(raw)!=tuple(d['context']):self.structure_ok=False;continue
            parent=tuple(stack);self.by[parent].append(d)
            if d['is_block']:
                label=context_key(d)[-1];ctx=parent+(idx,); labels=tuple(raw)+(label,);self.labels[ctx]=labels
                kinds=[c.split(' ',1)[0] for c in labels]
                if kinds[0]=='http' and all(k in ('http','server','location') for k in kinds):
                    self.contexts.append(ctx);self.aliases[labels].append(ctx)
                stack.append(idx);raw.append(label)
    def resolve(self,ctx,name):
        ctx=tuple(ctx); family=FAMILIES.get(name,{name})
        if ctx and isinstance(ctx[0],str):
            matches=self.aliases.get(ctx,[]);ctx=matches[0] if len(matches)==1 else ()
        if not self.structure_ok or ctx not in self.contexts or (name not in SCALARS and name not in FAMILIES):return {'status':'UNKNOWN','reason':'UNSUPPORTED_OR_AMBIGUOUS_SCOPE','values':[],'evidence':[]}
        if not complete(self.ir):return {'status':'UNKNOWN','reason':'INCOMPLETE_CONTEXT','values':[],'evidence':[]}
        if name=='add_header' and any(d['name']=='add_header_inherit' for d in self.ir['directives']):return {'status':'UNKNOWN','reason':'CUSTOM_HEADER_INHERITANCE','values':[],'evidence':[]}
        # Conditional subcontexts are not silently flattened into the parent.
        if any(c[:len(ctx)]==ctx and len(c)>len(ctx) and self.labels[c[:len(ctx)+1]][-1].split(' ',1)[0] in ('if','limit_except') and any(d['name'] in family for d in ds) for c,ds in self.by.items()):return {'status':'UNKNOWN','reason':'CONDITIONAL_OVERRIDE','values':[],'evidence':[]}
        for i in range(len(ctx),0 if name!='error_log' else -1,-1):
            ds=[d for d in self.by[ctx[:i]] if not d['is_block'] and d['name'] in family]
            if ds:
                if name in SCALARS and len(ds)!=1:return {'status':'UNKNOWN','reason':'DUPLICATE_SCALAR','values':[],'evidence':[evidence(d) for d in ds]}
                return {'status':'EXPLICIT' if i==len(ctx) else 'INHERITED','values':[d['args'] for d in ds],'evidence':[evidence(d) for d in ds]}
        if name in DEFAULTS:return {'status':'DEFAULT','values':[DEFAULTS[name]],'evidence':[],'reason':'DOCUMENTED_HTTP_DEFAULT'}
        return {'status':'UNSPECIFIED','values':[],'evidence':[],'reason':'NO_EXPLICIT_VALUE_OR_MODELLED_DEFAULT'}

# V2: local observations are deliberately not global effective verdicts.
_BaseSquid=SquidACL
class SquidACL(_BaseSquid):
    def match(self,name,request):
        neg=name.startswith('!'); key=name[1:] if neg else name
        defs=self.defs.get(key,[])
        types={d['args'][1] for d in defs}
        if types not in ({'at_step'},{'ssl::server_name'}):return super().match(name,request)
        tokens=[v for d in defs for v in d['args'][2:]]
        if types=={'at_step'}:
            step=request.get('step'); result=step in tokens if step in ('SslBump1','SslBump2','SslBump3','GeneratingCONNECT') and all(v in ('SslBump1','SslBump2','SslBump3','GeneratingCONNECT') for v in tokens) else U
        else:
            # Caller supplies Squid's effective names at the current handshake step,
            # not an HTTP Host or an assumed SNI. Options/external lists stay unknown.
            names=request.get('effective_tls_names')
            if not names or isinstance(names,str) or any(v.startswith(('-', '/')) or '*' in v or ' ' in v for v in tokens):result=U
            else:
                def matches(h,v):
                    h=h.lower().rstrip('.');v=v.lower().rstrip('.')
                    return h==v.lstrip('.') or (v.startswith('.') and h.endswith(v))
                result=any(matches(h,v) for h in names for v in tokens)
        return not result if neg and result is not U else result
    def evaluate(self,request):
        if complete(self.ir):return super().evaluate(request)
        # Never promote a fragment to a global access verdict. Provide local evidence.
        local=dict(self.ir,context_complete=True,issues=[],reference_dependencies=[],classification_diagnostics=[])
        observed=SquidACL(local).evaluate(request)
        return {'decision':'UNKNOWN','reason':'INCOMPLETE_CONTEXT','local_decision':observed['decision'],'trace':observed['trace']}

# Defaults independent of TLS version and filesystem paths. Empty family = no configured policy.
SCALARS.update('ssl_protocols ssl_ciphers ssl_certificate_key proxy_ssl_protocols proxy_ssl_ciphers proxy_ssl_verify_depth ssl_session_tickets ssl_prefer_server_ciphers proxy_buffering proxy_request_buffering proxy_redirect'.split())
# certificates can repeat; proxy_redirect may repeat and has special inheritance.
SCALARS.difference_update({'ssl_certificate_key','proxy_redirect'})
FAMILIES.update({'ssl_certificate':{'ssl_certificate'},'ssl_certificate_key':{'ssl_certificate_key'}})
DEFAULTS.update({'proxy_ssl_verify_depth':['1'],'ssl_session_tickets':['on'],'ssl_prefer_server_ciphers':['off'],'proxy_buffering':['on'],'proxy_request_buffering':['on']})
EMPTY_DEFAULTS={'add_header','allow|deny','limit_req','limit_conn'}
_BaseNginx=NginxEffective
class NginxEffective(_BaseNginx):
    def __init__(self,ir):
        super().__init__(ir)
        self.fragment_contexts=set()
        if not self.contexts and self.structure_ok:
            self.fragment_contexts.add(())
            self.labels[()]=('FRAGMENT_ROOT',)
            for ctx,labels in list(self.labels.items()):
                if ctx and all(x.split(' ',1)[0] in ('server','location') for x in labels):
                    self.fragment_contexts.add(ctx)
            self.contexts=sorted(self.fragment_contexts)
            for c in self.contexts:
                if c:self.aliases[self.labels[c]].append(c)
    def resolve(self,ctx,name):
        ctx=tuple(ctx)
        if ctx and isinstance(ctx[0],str):
            matches=self.aliases.get(ctx,[])
            if len(matches)!=1:return {'status':'UNKNOWN','reason':'AMBIGUOUS_SCOPE','values':[],'evidence':[]}
            ctx=matches[0]
        family=FAMILIES.get(name,{name})
        if not self.structure_ok or ctx not in self.contexts or name not in SCALARS|set(FAMILIES):return {'status':'UNKNOWN','reason':'UNSUPPORTED_OR_AMBIGUOUS_SCOPE','values':[],'evidence':[]}
        # Retain old safety checks for conditional and custom inheritance.
        if name=='add_header' and any(d['name']=='add_header_inherit' for d in self.ir['directives']):return {'status':'UNKNOWN','reason':'CUSTOM_HEADER_INHERITANCE','values':[],'evidence':[]}
        if any(c[:len(ctx)]==ctx and len(c)>len(ctx) and self.labels.get(c[:len(ctx)+1],('unknown',))[-1].split(' ',1)[0] in ('if','limit_except') and any(d['name'] in family for d in ds) for c,ds in self.by.items()):return {'status':'UNKNOWN','reason':'CONDITIONAL_OVERRIDE','values':[],'evidence':[]}
        full=complete(self.ir) and not self.fragment_contexts
        low=0 if self.fragment_contexts or name=='error_log' else 1
        for i in range(len(ctx),low-1,-1):
            ds=[d for d in self.by[ctx[:i]] if not d['is_block'] and d['name'] in family]
            if not ds:continue
            ev=[evidence(d) for d in ds]
            if name in SCALARS and len(ds)!=1:return {'status':'UNKNOWN','reason':'DUPLICATE_SCALAR','values':[],'evidence':ev}
            status='EXPLICIT' if i==len(ctx) else 'INHERITED'
            return {'status':status if full else 'OBSERVED_LOCAL','local_status':status,'effective_confirmed':full,'values':[d['args'] for d in ds],'evidence':ev,'reason':'RESOLVED' if full else 'LOCAL_EVIDENCE_ONLY'}
        if not full:return {'status':'UNKNOWN','reason':'MISSING_EFFECTIVE_CONTEXT','values':[],'evidence':[],'effective_confirmed':False}
        if name in DEFAULTS:return {'status':'DEFAULT','values':[DEFAULTS[name]],'evidence':[],'reason':'DOCUMENTED_HTTP_DEFAULT','effective_confirmed':True}
        if name in EMPTY_DEFAULTS:return {'status':'DEFAULT','values':[],'evidence':[],'reason':'NO_CONFIGURED_POLICY','effective_confirmed':True}
        return {'status':'UNSPECIFIED','values':[],'evidence':[],'reason':'NO_EXPLICIT_VALUE_OR_MODELLED_DEFAULT','effective_confirmed':False}
