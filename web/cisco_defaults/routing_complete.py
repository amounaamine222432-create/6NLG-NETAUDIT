"""Conditional IPv4 routing authentication; no adjacency or secret validity claim."""
from ipaddress import IPv4Address


def evaluate(doc,cid):
    rt=doc['routing']; interfaces=doc.get('interfaces') or []
    if not interfaces or len({i['name'] for i in interfaces})!=len(interfaces):return None
    def index(items,key):
        d={}
        for x in items:
            k=key(x)
            if k in d:raise ValueError('duplicate scope')
            d[k]=x
        return d
    def classmask(a):
        first=int(a)>>24
        if first<128:return 0xff000000
        if first<192:return 0xffff0000
        if first<224:return 0xffffff00
        raise ValueError('unsupported classful network')
    def candidates(nets,rip=False):
        if not nets:raise ValueError('missing networks')
        names=set()
        for i in interfaces:
            if i.get('vrf') not in (None,'default') or i.get('admin_enabled') is False:continue
            for a in (i.get('ipv4') or {}).get('addresses') or []:
                addr=int(IPv4Address(a['address']))
                for n in nets:
                    target=int(IPv4Address(n if rip else n['address']))
                    mask=classmask(target) if rip or n.get('wildcard_mask') is None else 0xffffffff ^ int(IPv4Address(n['wildcard_mask']))
                    if addr&mask==target&mask:names.add(i['name'])
        if not names:raise ValueError('no interface association')
        return names
    def auth(local,default=None):
        out={}
        for field,marker in [('method','mode_setting'),('key_chain_reference','key_chain_setting')]:
            a=local or {}; d=default or {}
            if a.get(marker)=='configured' and a.get(field) is None:raise ValueError('missing local authentication value')
            out[field]=None if a.get(marker)=='removed' else a.get(field) if a.get(field) is not None else None if d.get(marker)=='removed' else d.get(field)
        return out
    def combined(vals):
        return 'FAIL' if False in vals else 'PASS' if vals and all(x is True for x in vals) else None
    try:
        chains=index(rt.get('key_chains') or [],lambda x:x['name'])
        def check_chain(a,level):
            ref=a.get('key_chain_reference'); ch=chains.get(ref)
            if not ch:return False
            if level==1:return True
            keys=index(ch.get('keys') or [],lambda k:k['identifier'])
            if not keys:return False
            if level==2:return True
            vals=[k.get('secret_configured') for k in keys.values()]
            return False if False in vals else True if all(v is True for v in vals) else None
        if cid.startswith('3.3.1.'):
            processes=rt.get('eigrp') or []; named=[]; classic=[]; af_results=[]; default_results=[]
            if not processes:return None
            if any(p.get('enabled') is False for p in processes):return None
            index(processes,lambda p:(p['mode'],p.get('name'),p.get('afi'),p.get('autonomous_system')))
            classic_settings=index(rt.get('eigrp_interfaces') or [],lambda x:(x['afi'],x['autonomous_system'],x.get('network_instance') or 'default',x['interface']))
            for p in processes:
                if p['mode']=='classic':
                    if p.get('afi')!='ipv4' or p.get('address_families'):return None
                    scopes=[p]
                else:
                    scopes=p.get('address_families') or []
                    if not scopes or any(a.get('afi')!='ipv4' or a.get('network_instance') not in (None,'default') or a.get('safi') not in (None,'unicast') for a in scopes):return None
                    index(scopes,lambda a:a['autonomous_system'])
                for scope in scopes:
                    if scope.get('enabled') is False or scope.get('topologies'):return None
                    names=candidates(scope.get('networks'))
                    passive=index(scope.get('passive_interfaces') or [],lambda x:x['interface'])
                    settings=index(scope.get('interface_settings') or [],lambda x:x['interface'])
                    if scope.get('neighbors'):return None
                    default=settings.get('default',{})
                    if p['mode']=='named':
                        af_results.append(scope.get('autonomous_system') is not None);default_results.append('default' in settings)
                    for name in sorted(names):
                        if p['mode']=='classic':
                            local=classic_settings.get(('ipv4',scope['autonomous_system'],'default',name),{})
                            if name in settings:return None
                        else:local=settings.get(name,{})
                        if local.get('enabled',default.get('enabled')) is False or (local.get('enabled') is None and default.get('enabled') is False):continue
                        is_passive=local.get('passive')
                        if is_passive is None:is_passive=passive.get(name,{}).get('passive',default.get('passive',scope.get('passive_default')))
                        if is_passive is True:continue
                        target=named if p['mode']=='named' else classic
                        target.append(auth(local.get('authentication'),default.get('authentication') if p['mode']=='named' else None))
            suffix=int(cid.rsplit('.',1)[1])
            if suffix<=3:return combined([check_chain(a,suffix) for a in named+classic])
            if suffix==4:return combined(af_results)
            if suffix==5:return combined(default_results)
            objs=named if suffix in (6,7) else classic
            return combined([check_chain(a,1) if suffix in (6,8) else a.get('method')=='md5' for a in objs])
        if cid.startswith('3.3.3.'):
            ps=rt.get('rip') or []
            if len(ps)!=1:return None
            p=ps[0]
            if p.get('declared') is False or p.get('network_instance') not in (None,'default') or p.get('address_families'):return None
            names=candidates(p.get('network_statements'),True)
            settings=index(p.get('interface_settings') or [],lambda x:x['interface'])
            orphan=index([x for x in rt.get('interface_authentication') or [] if x['protocol']=='rip' and x.get('network_instance') in (None,'default')],lambda x:x['interface'])
            vals=[]; suffix=int(cid.rsplit('.',1)[1])
            for name in sorted(names):
                x=settings.get(name,{})
                if x.get('passive') is True:continue
                # Version must be explicit, not inferred from the presence of MD5.
                versions=[x.get('send_versions'),x.get('receive_versions')]
                if any(v is not None and v!=[2] for v in versions):return None
                if p.get('version')!=2 and versions!=[[2],[2]]:return None
                a=x.get('authentication'); b=orphan.get(name,{}).get('authentication')
                if a and b and a!=b:return None
                a=a or b or {}
                ref=None if a.get('key_chain_setting')=='removed' else a.get('key_chain_reference')
                if suffix<=4:vals.append(check_chain({'key_chain_reference':ref},min(suffix,1) if suffix==4 else suffix))
                else:vals.append(a.get('mode_setting')!='removed' and a.get('method')=='message_digest' and str(a.get('algorithm') or a.get('native_method') or '').lower()=='md5')
            return combined(vals)
    except (ValueError,KeyError,TypeError):return None
    return None
