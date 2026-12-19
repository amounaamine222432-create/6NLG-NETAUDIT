"""Finite partition of supported static ACL predicates; no DNS or authentication inference."""
import ipaddress,re,itertools
from foundations import SquidACL,complete,evidence,all3

class AbstractACL(SquidACL):
    def match(self,name,request):
        neg=name.startswith('!'); key=name.lstrip('!'); defs=self.defs.get(key,[])
        if defs and all(d['args'][1]=='proxy_auth' and d['args'][2:]==['REQUIRED'] for d in defs):
            val=request.get('authenticated');return (not val if neg else val) if val is not None else None
        return super().match(name,request)

def evaluate_partition(ir,limit=100000):
    a=AbstractACL(ir); rules=a.rules; axes={}; values={}; unsupported=set()
    for r in rules:
        for t in r['args'][1:]:
            k=t.lstrip('!')
            if k=='all' and k not in a.defs:continue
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
