"""Explicit synthetic SNMP scope; no inference of hidden users from CFG alone."""
from ipaddress import IPv4Network, IPv4Address

IDS={f'1.5.{i}' for i in range(1,11)}
def assess(doc, policy, cid):
    p=policy.get('snmp_scope') or {}; s=doc['system']['snmp']; comm=s.get('communities') or []; groups=s.get('groups') or []; users=s.get('users') or []; hosts=s.get('hosts') or []
    if p.get('synthetic') is not True or p.get('configuration_complete') is not True: return None
    required=p.get('required'); v3=p.get('v3_present'); inv=p.get('v3_inventory_complete') is True
    active=bool(comm or groups or users or hosts or s.get('enabled') is True)
    if s.get('enabled') is False and active: return None
    if v3 is False and (groups or users or any(str(h.get('version'))=='3' for h in hosts) or '3' in [str(v) for v in s.get('versions') or []]): return None
    def result(v,r):return v,r+' (périmètre SNMP synthétique déclaré)'
    if cid=='1.5.1':
        if required is True and active:return result('NOT_APPLICABLE','SNMP requis par la politique')
        if required is False and active:return result('FAIL','SNMP actif alors que non requis')
        if required is False and s.get('enabled') is False:return result('PASS','SNMP explicitement désactivé')
    if cid in ('1.5.5','1.5.6','1.5.7','1.5.8','1.5.9','1.5.10') and required is False and s.get('enabled') is False and not active:return result('NOT_APPLICABLE','SNMP désactivé et non requis')
    if not active or required is not True:return None
    if cid in ('1.5.5','1.5.6'):
        if not comm:
            if inv and v3 is True:return result('NOT_APPLICABLE','Aucune communauté v1/v2c dans inventaire déclaré')
            return None
        if any(not c.get('access_list') for c in comm):return result('FAIL','Communauté sans ACL')
        acls=doc['security'].get('acls') or []; selected=[[a for a in acls if a['name']==c['access_list']] for c in comm]
        if any(len(a)>1 for a in selected):return None
        if any(not a for a in selected):return result('FAIL','ACL référencée absente')
        if cid=='1.5.5':return None # existing evaluator handles valid attachment
        try: nets=[IPv4Network(n) for n in p.get('allowed_sources',[])]
        except (ValueError,TypeError):return None
        if not nets:return None
        # Only standard, ordered permit-prefix then optional final deny-any; other syntax remains unknown.
        for (a,) in selected:
            es=a.get('entries') or []
            if a.get('family')!='ipv4' or not es:return None
            seq=[e.get('sequence') for e in es]
            if any(type(n) is not int for n in seq) or seq!=sorted(set(seq)):return None
            permitted=False
            for i,e in enumerate(es):
                if any(e.get(k) for k in ('protocol','destination','source_port','destination_port','unparsed_clauses','tcp_established')):return None
                src=e.get('source') or {}; action=e.get('action')
                if action=='deny' and src.get('kind')=='any' and i==len(es)-1:continue
                if action!='permit':return None
                try:
                    if src.get('kind')=='any':net=IPv4Network('0.0.0.0/0')
                    elif src.get('kind')=='host':net=IPv4Network(str(src['address'])+'/32')
                    elif src.get('kind')=='wildcard':
                        mask=IPv4Address(int(IPv4Address(src['wildcard_mask'])) ^ 0xffffffff);net=IPv4Network((src['address'],str(mask)),strict=False)
                    else:return None
                except (ValueError,KeyError,TypeError):return None
                if not any(net.subnet_of(n) for n in nets):return result('FAIL','ACL autorise des sources hors politique')
                permitted=True
            if not permitted:return None
        return result('PASS','ACL standard limitée aux sources autorisées')
    if cid=='1.5.7':return result('PASS' if hosts else 'FAIL','Hôte SNMP configuré' if hosts else 'Aucun hôte dans configuration déclarée complète')
    if cid=='1.5.8':return result('PASS' if s.get('snmp_traps_enabled') is True else 'FAIL','Exigence de commande explicite traps SNMP')
    if cid in ('1.5.9','1.5.10'):
        if not inv:return None
        if v3 is False:return result('NOT_APPLICABLE','Inventaire opérationnel simulé sans SNMPv3')
        if v3 is not True:return None
        if cid=='1.5.9':
            if not groups:return None
            if any(g.get('security_level') in ('noauth','auth') for g in groups):return result('FAIL','Groupe sans priv')
            if all(g.get('security_level')=='priv' for g in groups):return result('PASS','Groupes avec priv')
        if cid=='1.5.10':
            if not users:return None
            vals=[]
            for u in users:
                if str(u.get('version'))!='3':return None
                alg=str(u.get('privacy_algorithm') or '').lower().replace(' ','').replace('-',''); gs=[g for g in groups if g.get('name')==u.get('group_reference')]
                if len(gs)!=1:return None
                if gs[0].get('security_level') in ('noauth','auth') or alg in ('des','3des') or u.get('privacy_secret_configured') is False:vals.append(False)
                elif alg in ('aes128','aes192','aes256') and gs[0].get('security_level')=='priv' and u.get('privacy_secret_configured') is True:vals.append(True)
                else:vals.append(None)
            if False in vals:return result('FAIL','Utilisateur sans confidentialité AES requise')
            if all(v is True for v in vals):return result('PASS','Utilisateurs SNMPv3 avec AES >=128')
    return None
