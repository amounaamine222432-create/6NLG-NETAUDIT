"""Conditional OSPFv2 evidence, scoped per process and interface.
No operational adjacency claim; unsupported VRF/virtual-link cases abstain.
"""
from ipaddress import ip_address, ip_network


def evaluate(doc,cid):
    rt=doc['routing']; ps=rt.get('ospf') or []; interfaces=doc.get('interfaces') or []
    if not ps or not interfaces or any(p.get('version')!=2 or p.get('network_instance') not in (None,'default') or p.get('virtual_links') for p in ps):return None
    if len({p['identifier'] for p in ps})!=len(ps) or len({i['name'] for i in interfaces})!=len(interfaces):return None
    def area_id(a):
        try:return str(ip_address(int(a))) if str(a).isdigit() else str(ip_address(a))
        except ValueError:return str(a)
    def matches(addr,n):
        if n.get('wildcard_mask') is not None:
            w=int(ip_address(n['wildcard_mask']));return int(ip_address(addr)) & ~w == int(ip_address(n['address'])) & ~w
        return ip_address(addr) in ip_network(n['prefix'])
    bindings={}; active=[]; areas=[]
    for p in ps:
        known={}
        for a in p.get('areas') or []:
            k=area_id(a['area_id'])
            if k in known:return None
            known[k]=a
        observed=set()
        for i in interfaces:
            if i.get('vrf') not in (None,'default'):continue
            name=i['name']; explicit=[area_id(b['area']) for b in i.get('ospf_bindings') or [] if b['version']==2 and b['process']==p['identifier']]
            found=set(explicit) if explicit else {area_id(n['area']) for n in p.get('network_statements') or [] for addr in (i.get('ipv4') or {}).get('addresses') or [] if matches(addr['address'],n)}
            if len(found)>1:return None
            if not found:continue
            if name in bindings:return None
            bindings[name]=p['identifier']; observed.update(found)
            if i.get('admin_enabled') is False or name in (p.get('passive_interfaces') or []):continue
            if p.get('passive_default') is True and name not in (p.get('non_passive_interfaces') or []):continue
            active.append((p,name))
        if not observed:return None
        for aid in observed|set(known):areas.append((known.get(aid) or {}).get('authentication') or {})
    if cid=='3.3.2.1':
        vals=[a.get('method')=='message_digest' and a.get('mode_setting')!='removed' for a in areas]
    else:
        if not active:return None
        vals=[]
        for p,name in active:
            objs=[x for x in rt.get('interface_authentication') or [] if x.get('protocol')=='ospf' and x['interface']==name and x.get('network_instance') in (None,'default')]
            scoped=[x for x in p.get('interface_settings') or [] if x['interface']==name and x.get('authentication')]
            auths=[x.get('authentication') or {} for x in objs+scoped]
            if len(auths)>1 and any(a!=auths[0] for a in auths):return None
            keys=(auths[0] if auths else {}).get('keys') or []
            if len({k.get('key_id') for k in keys})!=len(keys):return None
            vals.append(any(k.get('kind')=='message_digest' and str(k.get('algorithm') or '').lower()=='md5' and k.get('secret_configured') is True and k.get('local_setting')!='removed' for k in keys))
            if not vals[-1] and any(k.get('secret_configured') is None for k in keys):return None
    return ('PASS' if all(vals) else 'FAIL') if vals else None
