"""Phase 4 CLI: strict verdicts plus explicitly conditional static assessment.
No fabricated attestations, no mutation of IR, no production activation.
"""
import argparse,csv,json,re
from pathlib import Path
from .evaluators_final import run as strict_run, LINES
from .integration_contract import prepare_snapshot,VERDICTS
from .resolver_final import resolve_final
from audit_engine.cis90_aaa import evaluate_aaa
from .ospf_complete import evaluate as evaluate_ospf_complete
from .routing_complete import evaluate as evaluate_routing_complete

EXEC_SOURCE='https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/fundamentals/command/cf_command_ref/D_through_E.html'
CIS='CIS Cisco IOS 15 Benchmark v4.1.1 (2022-04-11)'
# These are CIS-documented candidates, not platform-approved defaults.
DEFAULT_CANDIDATES={
 '1.1.1':('aaa','enabled',False,True,13),
 '1.4.2':('ip_services','password_encryption_service',False,True,65),
 '2.1.4':('ip_services','dhcp_service_enabled',True,False,106),
 '2.1.5':('ip_services','identd_enabled',False,False,108),
 '2.1.6':('ip_services','tcp_keepalives_in_enabled',False,True,110),
 '2.1.7':('ip_services','tcp_keepalives_out_enabled',False,True,112),
}
TIMEOUTS={'1.2.6','1.2.7','1.2.8','1.2.9','1.2.10'}
PAGES={'1.1.2':14,'1.1.3':16,**{f'1.1.{i}':24+2*(i-7) for i in range(7,12)},'1.1.6':22,'1.2.2':36,'1.2.1':34,'1.4.3':67,'1.4.1':63,'2.2.4':122,'2.2.6':126,'2.2.7':128,'2.3.1.2':133,'2.3.1.3':135,'2.3.1.4':137,'2.3.2':139,'2.4.3':145,'3.1.3':154,'2.4.1':141,'1.3.1':57,'1.3.2':60,'1.3.3':62}

def run(ir,*,partial_config=True,declare_complete=False,assume_ios15_defaults=False,attestation=None,defaults=None,operational=None,now=None,lab_profile=None):
    if any(type(x) is not bool for x in (partial_config,declare_complete,assume_ios15_defaults)):raise ValueError('Boolean options required')
    if partial_config and (declare_complete or assume_ios15_defaults):raise ValueError('Complete assumptions forbidden for partial input')
    if assume_ios15_defaults and not declare_complete:raise ValueError('Defaults hypothesis requires completeness declaration')
    doc=prepare_snapshot(ir)
    base=strict_run(doc,partial_config=partial_config,attestation=attestation,defaults=defaults,operational=operational,now=now)
    evidence=resolve_final(doc,partial_config=partial_config,attestation=attestation,defaults=defaults,operational=operational,now=now)
    s=doc['system']; aaa=s['aaa']; nt=s['ntp']; log=s['logging']; rt=doc['routing']; lines=s['management'].get('lines') or []; interfaces=doc.get('interfaces') or []
    device=doc['device']; vendor=device.get('vendor'); version=device.get('software_version')
    ios_candidate=bool(isinstance(version,str) and re.fullmatch(r'15\.\d+(?:\(\d+[A-Za-z]?\))?(?:[A-Za-z]+\d*)?',version) and (vendor is None or vendor.lower()=='cisco'))
    if assume_ios15_defaults and not ios_candidate:raise ValueError('IOS 15 hypothesis incompatible with IR')
    bykind=lambda kind:[x for x in lines if re.fullmatch(r'(?:con|console)\s+\d+(?:\s+\d+)?' if kind=='con' else kind+r'\s+\d+(?:\s+\d+)?',x['name'].lower())]
    aaa_rows={x['cis_id']:x for x in evaluate_aaa(doc,partial_config=False)} if declare_complete else {}
    # Inferences are deliberately separate from strict evidence; no synthetic attestation.
    def infer(cid,row):
        def decision(v,reason,source=None,extra=()):return v,reason,source or f'{CIS}, p. {PAGES.get(cid,"voir recommandation "+cid)}',list(extra)
        if row['status']!='UNKNOWN' or row['evidence_origin']=='CONFLICT' or evidence['context']['conflicts']:return None
        er=evidence['controls'][cid]
        if er['applicability']['status']=='CONFLICT' or any(o['status']=='CONFLICT' for o in er['observations']):return None
        # Do not infer physical inventory, business intent, SNMP users hidden from running-config,
        # or RIP version from the absence of a command.
        if cid.startswith('3.3.') and row['applicability']=='UNDETERMINED':
            proto='eigrp' if cid.startswith('3.3.1.') else 'ospf' if cid.startswith('3.3.2.') else 'rip' if cid.startswith('3.3.3.') else 'bgp'
            extra_objects=(rt.get('eigrp_interfaces') if proto=='eigrp' else None) or any(x.get('protocol')==proto for x in rt.get('interface_authentication') or []) or (proto=='ospf' and any(i.get('ospf_bindings') for i in interfaces))
            if not rt.get(proto) and not extra_objects:
                return decision('NOT_APPLICABLE','Aucune configuration du protocole observée; absence supposée exhaustive',extra=('inventaire des protocoles exhaustif',))
        if cid.startswith(('3.3.1.','3.3.3.')):
            v=evaluate_routing_complete(doc,cid)
            if v:return decision(v,'Authentification IPv4 associée aux processus, interfaces et chaînes de clés',f'{CIS}, pp. 163–180, 185–194',('inventaire de routage et interfaces exhaustif',))
        if row['applicability']!='APPLICABLE':return None
        if cid in LINES:
            kind=LINES[cid]
            prefix=r'^(?:con|console)(?:\s|$)' if kind=='con' else '^'+kind+r'(?:\s|$)'
            if kind in evidence['overlapping_line_kinds'] or len(bykind(kind))!=sum(bool(re.match(prefix,x['name'].lower())) for x in lines):return None
        if cid=='1.1.5' and bykind('tty') and 'tty' not in evidence['overlapping_line_kinds'] and aaa_rows[cid]['status']=='PASS':
            return decision('PASS','Authentification AAA résolue sur les TTY déclarées',extra=('inventaire TTY exhaustif',))
        if cid=='1.2.5' and bykind('vty') and 'vty' not in evidence['overlapping_line_kinds']:
            # The current normalizer stores only inbound access-class references.
            refs=[x.get('access_list') for x in bykind('vty')]; acls=doc['security'].get('acls') or []
            matches=[[a for a in acls if a['name']==r] for r in refs]
            if any(len(x)>1 for x in matches):return None
            if any(not r or not m for r,m in zip(refs,matches)):return decision('FAIL','ACL entrante absente ou référence non résolue',f'{CIS}, pp. 42–43')
            if all(m[0].get('family')=='ipv4' and m[0].get('entries') for m in matches):return decision('PASS','ACL IPv4 entrante référencée sur toutes les VTY; politique évaluée séparément par 1.2.4',f'{CIS}, pp. 42–43',('inventaire VTY et ACL exhaustif',))
        if cid in ('2.2.3','2.2.5'):
            value=log.get('console_severity' if cid=='2.2.3' else 'trap_severity')
            if value in ('emergencies','alerts','critical','errors','warnings','notifications','informational','debugging'):
                return decision('PASS' if value==('critical' if cid=='2.2.3' else 'informational') else 'FAIL','Niveau exact selon le titre CIS',f'{CIS}, pp. 120–125',('interprétation niveau exact, non seuil',))
        if cid in ('3.3.2.1','3.3.2.2'):
            v=evaluate_ospf_complete(doc,cid)
            if v:return decision(v,'Authentification OSPFv2 évaluée par processus, zone et interface active',f'{CIS}, pp. 181–184',('inventaire OSPFv2 et interfaces exhaustif',))
        if cid=='3.3.4.1':
            processes=rt.get('bgp') or []
            if processes and all(not p.get('address_families') and not p.get('peer_groups') and p.get('network_instance') in (None,'default') for p in processes):
                peers=[(p['local_as'],n) for p in processes for n in p.get('neighbors') or []]
                if peers and len({(a,n['peer']) for a,n in peers})==len(peers) and all(n.get('kind')=='neighbor' and n.get('remote_as') is not None and not n.get('inherited_group') and (n.get('authentication') or {}).get('method')=='tcp_md5' and (n.get('authentication') or {}).get('secret_configured') is True and (n.get('authentication') or {}).get('local_setting')!='removed' for a,n in peers):
                    return decision('PASS','Tous les voisins BGP directs observés utilisent un secret TCP MD5',f'{CIS}, pp. 195–196',('inventaire des voisins BGP exhaustif',))
        if cid in ('1.5.2','1.5.3','1.5.4'):
            # Only conditional coverage: never synthesize an inventory or a default.
            communities=s['snmp'].get('communities') or []
            if not communities:
                # Only the community-based negative requirements; this says
                # nothing about hidden SNMPv3 users or whether SNMP is needed.
                return decision('PASS','Aucune communauté SNMP configurée dans l’inventaire déclaré exhaustif',extra=('inventaire des communautés SNMP exhaustif, y compris commandes de retrait',))
            if communities:
                if cid=='1.5.4' and all(c.get('access')=='ro' for c in communities):
                    return decision('PASS','Toutes les communautés observées sont RO',extra=('inventaire des communautés SNMP exhaustif',))
                if cid in ('1.5.2','1.5.3'):
                    weak='private' if cid=='1.5.2' else 'public'
                    def classified_other(c):
                        kind=c.get('weak_default_kind')
                        return c.get('default_name_classification_verified') is True and ((kind is None and c.get('weak_default_name') is False) or (kind in ('public','private') and kind!=weak and c.get('weak_default_name') is True))
                    if all(classified_other(c) for c in communities):
                        return decision('PASS',f'Aucune communauté {weak} parmi les identifiants classifiés',extra=('inventaire des communautés SNMP exhaustif',))
        if cid=='1.5.5':
            communities=s['snmp'].get('communities') or []
            if communities and any(not c.get('access_list') for c in communities):return decision('FAIL','Communauté SNMP sans ACL dans configuration déclarée',f'{CIS}, pp. 77–78')
            # Attachment is distinct from the authorized-source policy (1.5.6).
            acls=doc['security'].get('acls') or []
            if communities:
                matches=[[a for a in acls if a['name']==c.get('access_list')] for c in communities]
                if any(len(m)>1 for m in matches):return None
                if any(not m for m in matches):return decision('FAIL','Référence ACL SNMP absente de l’inventaire déclaré exhaustif',f'{CIS}, pp. 77–78',('inventaire ACL exhaustif',))
                if all(m[0].get('family')=='ipv4' and m[0].get('entries') for m in matches):
                    return decision('PASS','Chaque communauté SNMP référence une ACL IPv4 définie et non vide; politique évaluée séparément par 1.5.6',f'{CIS}, pp. 77–78',('inventaire des communautés SNMP et ACL exhaustif',))
        if cid=='1.5.9':
            groups=s['snmp'].get('groups') or []
            if groups and len({g['name'] for g in groups})==len(groups) and all(g.get('security_level')=='priv' for g in groups):return decision('PASS','Tous les groupes SNMPv3 observés exigent priv',f'{CIS}, pp. 85–86')
        if cid in ('2.1.1.1.1','2.1.1.1.2'):
            field='hostname' if cid.endswith('.1') else 'domain_name'
            if not s['identity'].get(field):return decision('FAIL','Identité requise absente de la configuration déclarée',f'{CIS}, pp. 90–93')
        if cid in ('1.2.3','1.2.11') and bykind('aux') and 'aux' not in evidence['overlapping_line_kinds']:
            ls=bykind('aux')
            if len(ls)==1 and ls[0]['name'].lower()=='aux 0':
                x=ls[0]; ok=x.get('exec_enabled') is False if cid=='1.2.3' else x.get('allowed_transports') in ([],['none']) and x.get('transport_input_removed') is not True
                if ok:return decision('PASS','Désactivation explicite sur AUX 0',f'{CIS}, pp. 38–39, 54–55')

        if cid in ('1.1.2','1.1.3',*[f'1.1.{i}' for i in range(7,12)]) and aaa.get('enabled') is True:
            rr=aaa_rows[cid]
            if rr['status'] in ('PASS','FAIL'):return decision(rr['status'],rr['reason'],extra=('listes AAA et références exhaustives',))
        if cid=='1.1.6' and bykind('vty') and aaa_rows[cid]['status']=='PASS':return decision('PASS','Authentification AAA résolue sur les VTY observées',extra=('inventaire VTY exhaustif',))
        if cid=='1.2.2' and bykind('vty') and all(x.get('allowed_transports')==['ssh'] and x.get('transport_input_removed') is not True for x in bykind('vty')):return decision('PASS','Toutes les VTY observées autorisent SSH uniquement',extra=('inventaire VTY exhaustif',))
        if cid=='1.2.1' and aaa.get('local_users') and all(x.get('privilege_level')==1 for x in aaa['local_users']):return decision('PASS','Tous les utilisateurs observés sont de privilège 1')
        if cid=='1.4.3' and aaa.get('local_users') and all(x.get('credential_configured') is True and (x.get('credential_type') or '').startswith('secret') for x in aaa['local_users']):return decision('PASS','Tous les utilisateurs observés utilisent secret')
        if cid in ('1.3.1','1.3.2','1.3.3') and not any(x['type']=={'1.3.1':'exec','1.3.2':'login','1.3.3':'motd'}[cid] for x in s['identity'].get('banners') or []):return decision('FAIL','Bannière requise absente du périmètre déclaré')
        if cid=='1.4.1' and aaa.get('enable_secret_configured') is None:return decision('FAIL','Aucun enable secret déclaré')
        absence={'2.2.4':log.get('destinations'),'2.2.7':log.get('source_interface'),'2.3.1.2':nt.get('authentication_keys'),'2.3.1.3':nt.get('trusted_key_ids'),'2.3.2':nt.get('servers'),'2.4.3':nt.get('source_interface')}
        if cid in absence and not absence[cid]:return decision('FAIL','Objet obligatoire absent de la configuration déclarée exhaustive')
        if cid=='2.2.6' and not any(x.get('category')=='debug' and x.get('format')=='datetime' for x in log.get('timestamps') or []):return decision('FAIL','Horodatage debug datetime absent')
        if cid=='2.3.1.1' and nt.get('servers') and nt.get('authentication_enabled') is None:
            return decision('FAIL','Commande ntp authenticate requise mais non observée avec des associations NTP configurées',extra=('exigence de configuration explicite, non état opérationnel',))
        if cid=='2.3.1.4':
            servers=[x for x in nt.get('servers') or [] if x.get('association_type')!='peer'];keys=nt.get('authentication_keys') or [];trusted=nt.get('trusted_key_ids') or []
            if servers and any(x.get('authentication_key_id') is None or x['authentication_key_id'] not in trusted or not any(k['key_id']==x['authentication_key_id'] for k in keys) for x in servers):return decision('FAIL','Serveur NTP sans clé liée, définie et approuvée')
            if servers and all(x.get('authentication_key_id') in trusted and len([k for k in keys if k['key_id']==x.get('authentication_key_id') and k.get('secret_configured') is True])==1 for x in servers):return decision('PASS','Toutes les associations serveur observées utilisent une clé définie et approuvée')
        if cid=='2.4.1' and interfaces and all(x.get('kind') not in (None,'unknown') for x in interfaces):
            loops=[x for x in interfaces if x.get('kind')=='loopback']
            if not loops:return decision('FAIL','Aucune interface Loopback observée')
            if len(loops)==1 and (loops[0].get('ipv4') or {}).get('addresses'):return decision('PASS','Une seule Loopback IPv4 adressée observée',extra=('interprétation cardinalité exacte',))
        if cid=='3.1.3' and interfaces and all(x.get('kind') not in (None,'unknown','tunnel') for x in interfaces):return decision('PASS','Aucune interface Tunnel dans inventaire déclaré exhaustif')
        if cid in TIMEOUTS:
            ls=bykind(LINES[cid]); vals=[x.get('idle_timeout_seconds') for x in ls]
            if vals and all(v is not None and 0<v<=600 for v in vals):return decision('PASS','Timeout explicite conforme sur toutes les lignes observées',extra=('inventaire des lignes exhaustif',))
            if assume_ios15_defaults and vals and all(v is None or 0<v<=600 for v in vals):
                return decision('PASS','Timeout implicite 600 s supposé applicable aux lignes sans valeur',EXEC_SOURCE,('profil IOS 15 et comportement par défaut supposés','absence de commande de retrait non représentée','inventaire des lignes exhaustif'))
        if assume_ios15_defaults and cid in DEFAULT_CANDIDATES:
            section,field,value,expected,page=DEFAULT_CANDIDATES[cid]
            if s[section].get(field) is None:return decision('PASS' if value==expected else 'FAIL',f'Défaut candidat {value!s} selon CIS',f'{CIS}, p. {page}',('profil IOS 15 applicable supposé',))
        return None
    for row in base['controls']:
        result=infer(row['cis_id'],row) if declare_complete and operational is None and defaults is None else None
        row.update(conditional_status=row['status'],conditional_reason=row['reason'],conditional_source=None,assumptions=[],conditional_only=False)
        if result:
            status,reason,source,extra=result
            row.update(conditional_status=status,conditional_reason=reason,conditional_source=source,assumptions=['running-config déclaré complet','couverture du parsing et de l’IR supposée exhaustive']+extra,conditional_only=True)
    base.update(mode='FINAL_STATIC_VERDICT_REVIEW',completeness_declared=declare_complete,completeness_verified=False,ios15_defaults_assumed=assume_ios15_defaults,conditional_counts={v:sum(x['conditional_status']==v for x in base['controls']) for v in sorted(VERDICTS)},conditional_changes=sum(x['conditional_only'] for x in base['controls']))
    if lab_profile is not None:
        if partial_config or not declare_complete or any(x is not None for x in (attestation,defaults,operational)):raise ValueError("Lab mode requires complete assumptions and isolated synthetic evidence")
        from .lab_scope import apply
        return apply(doc,base,lab_profile,run)
    return base

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__);g=p.add_mutually_exclusive_group(required=True);g.add_argument('--ir',type=Path);g.add_argument('--config',type=Path);p.add_argument('--mode',choices=['partial','complete','both'],default='both');p.add_argument('--out',type=Path,required=True)
    p.add_argument('--declare-complete',action='store_true');p.add_argument('--assume-ios15-defaults',action='store_true')
    for n in ('attestation','defaults','operational'):p.add_argument('--'+n,type=Path)
    a=p.parse_args(argv)
    if a.mode=='partial' and (a.declare_complete or a.assume_ios15_defaults):p.error('Complete assumptions require complete or both mode')
    if a.assume_ios15_defaults and not a.declare_complete:p.error('--assume-ios15-defaults requires --declare-complete')
    def load(p):return json.loads(p.read_text(encoding='utf-8-sig')) if p else None
    if a.config:
        from cli import normalize
        ir=normalize(a.config.read_text(encoding='utf-8-sig'))
    else:ir=load(a.ir)
    results={m:run(ir,partial_config=m=='partial',declare_complete=m=='complete' and a.declare_complete,assume_ios15_defaults=m=='complete' and a.assume_ios15_defaults,attestation=load(a.attestation),defaults=load(a.defaults),operational=load(a.operational)) for m in ('partial','complete') if a.mode in (m,'both')}
    a.out.mkdir(parents=True,exist_ok=False)
    for m,r in results.items():
        (a.out/(m+'.json')).write_text(json.dumps(r,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
        with (a.out/(m+'.csv')).open('x',encoding='utf-8',newline='') as f:
            w=csv.DictWriter(f,fieldnames=list(r['controls'][0]));w.writeheader();w.writerows(r['controls'])
        print(m,json.dumps({'strict':r['counts'],'conditional':r['conditional_counts'],'changes':r['conditional_changes']}))
    return 0
if __name__=='__main__':raise SystemExit(main())
