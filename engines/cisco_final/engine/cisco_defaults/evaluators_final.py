"""Direct CLI evaluation; no V1/V2/V3 verdict consumption, no production activation.
Conservative reuse of existing predicates, with explicit coverage and targeted corrections.
"""
import argparse,csv,json,re
from pathlib import Path
from collections import Counter
from audit_engine import cis90_all as old
from audit_engine.cis90_aaa import evaluate_aaa
from dependencies.management import analyze_management
from .integration_contract import prepare_snapshot, MANUAL, VERDICTS
from .registry import Registry
from .resolver_final import resolve_final
from .cli_review_v3 import attest,digest
from .inheritance_resolver import observe_inheritance
from .context import build_context

# Reviewed static predicates. Other predicates are explicitly provisional.
SCALAR={'1.1.1','1.4.1','1.4.2','2.1.1.1.1','2.1.1.1.2','2.1.1.1.4','2.1.1.1.5','2.1.1.2',*[f'2.1.{i}' for i in range(2,9)],'2.2.1','2.2.2','2.2.3','2.2.5','2.3.1.1','3.1.1'}
EXIST={'1.1.2','1.1.3',*[f'1.1.{i}' for i in range(7,12)],'1.3.1','1.3.2','1.3.3','2.2.4','2.2.6','2.3.1.2','2.3.2','1.5.7'}
LINES={'1.1.4':'con','1.1.5':'tty','1.1.6':'vty','1.2.2':'vty','1.2.3':'aux','1.2.5':'vty','1.2.6':'aux','1.2.7':'con','1.2.8':'tty','1.2.9':'vty','1.2.10':'vty','1.2.11':'aux'}
FACTS={'2.1.1.1.3':('rsa_modulus_bits',lambda v:v>=2048),'2.1.1.1.4':('ssh_timeout_seconds',lambda v:0<v<=60),'2.1.1.1.5':('ssh_authentication_retries',lambda v:0<v<=3),'2.1.1.2':('ssh_version',lambda v:str(v)=='2'),'2.2.1':('logging_enabled',lambda v:v is True)}
RANKS=('emergencies','alerts','critical','errors','warnings','notifications','informational','debugging')

def run(ir,*,partial_config=True,attestation=None,defaults=None,operational=None,now=None):
    doc=prepare_snapshot(ir); covered,scope,exceptions=attest(doc,attestation)
    if partial_config: covered=set()
    evidence=resolve_final(doc,partial_config=partial_config,attestation=attestation,defaults=defaults,operational=operational,now=now)
    reg=Registry(); s=doc['system']; a=s['aaa']; sn=s['snmp']; nt=s['ntp']; log=s['logging']; rt=doc['routing']; interfaces=doc.get('interfaces') or []
    lines=s['management'].get('lines') or []; users=a.get('local_users') or []; comm=sn.get('communities') or []; acls=doc['security'].get('acls') or []
    deps=analyze_management(doc,partial_config=True); aaa={r['cis_id']:r for r in evaluate_aaa(doc,partial_config=True)}
    ctx=build_context(doc,partial_config=partial_config); facts=(evidence.get('evidence') or {}).get('facts',{}); overlap=set(evidence['overlapping_line_kinds']); out=[]
    def aggregate(vals,full):
        if False in vals:return 'FAIL'
        return 'PASS' if vals and all(v is True for v in vals) and full else 'UNKNOWN'
    def ref(name):
        found=[x for x in acls if x['name']==name]
        if len(found)!=1:return None
        return found[0]
    def acl_status(name):
        x=ref(name)
        if not x or not x.get('entries'):return None
        # Existence and attachment are distinct from authorization policy.
        return True if x.get('family')=='ipv4' else None
    def byline(kind):return [l for l in lines if re.match(r'^(con|console)\s' if kind=='con' else '^'+kind+r'\s',l['name'],re.I)]
    def decide(cid,r,full):
        status=r['status']; reason=r['reason']; paths=r['ir_paths']; origin='DIRECT_REUSED_PREDICATE'
        def ret(v,why,p=None):return v,why,p or paths,'DIRECT_TARGETED_PREDICATE'
        if cid in LINES and LINES[cid] in overlap:return ret('UNKNOWN','Chevauchement des plages de lignes')
        if cid in ('1.2.2','1.2.11'):
            kind=LINES[cid]; vals=[]
            for l in byline(kind):
                x=l.get('allowed_transports'); removed=l.get('transport_input_removed')
                vals.append(None if x is None or removed is True else x==['ssh'] if kind=='vty' else x in ([],['none']))
            return ret(aggregate(vals,full),'Transport des lignes; couverture requise pour PASS')
        if cid in ('1.2.6','1.2.7','1.2.8','1.2.9','1.2.10'):
            vals=[None if l.get('idle_timeout_seconds') is None else 0<l['idle_timeout_seconds']<=600 for l in byline(LINES[cid])]
            return ret(aggregate(vals,full),'Timeout explicite 1–600 s; absence non résolue')
        if cid in ('1.2.4','1.2.5'):
            refs=[l.get('access_list') for l in byline('vty')]; vals=[acl_status(x) if x else None for x in refs]
            # IR does not encode direction or authorized management subnet reliably.
            return ret('UNKNOWN','Référence ACL '+('résolue' if True in vals else 'non résolue')+'; direction et politique autorisée à vérifier',['system.management.lines','security.acls'])
        if cid=='1.4.3':
            vals=[]
            for u in users:
                typ=u.get('credential_type') or ''; configured=u.get('credential_configured')
                vals.append(False if configured is False or (configured is True and typ.startswith('password')) else True if configured is True and typ.startswith('secret') else None)
            return ret(aggregate(vals,full),'Type de secret de chaque utilisateur; aucun secret exposé')
        if cid in ('1.5.2','1.5.3'):
            weak='private' if cid.endswith('.2') else 'public'; vals=[False if x.get('weak_default_kind')==weak else True if x.get('default_name_classification_verified') is True else None for x in comm]
            return ret('PASS' if full and not comm else aggregate(vals,full),'Classification des communautés SNMP')
        if cid=='1.5.4':
            vals=[False if x.get('access')=='rw' else True if x.get('access')=='ro' else None for x in comm]
            return ret('PASS' if full and not comm else aggregate(vals,full),'Absence de communauté RW')
        if cid in ('1.5.5','1.5.6'):
            vals=[acl_status(x.get('access_list')) if x.get('access_list') else None for x in comm]
            return ret('UNKNOWN','ACL SNMP référencée; politique d’accès et inventaire à confirmer')
        if cid=='1.5.10':
            vals=[]
            for u in sn.get('users') or []:
                if u.get('version') not in (None,'3'):continue
                alg=str(u.get('privacy_algorithm') or '').lower().replace(' ','').replace('-',''); groups=[g for g in sn.get('groups') or [] if g['name']==u.get('group_reference')]
                vals.append(False if alg and alg not in ('aes128','aes192','aes256','aes') else False if len(groups)==1 and groups[0]['security_level']!='priv' else True if alg in ('aes128','aes192','aes256') and len(groups)==1 and u.get('privacy_secret_configured') is True else None)
            return ret(aggregate(vals,full),'AES >=128 et groupe priv; taille AES non précisée reste inconnue')
        if cid=='2.1.1.1.3':return ret('UNKNOWN','Taille des clés RSA installées à confirmer opérationnellement')
        if cid in ('2.2.3','2.2.5'):
            val=log.get('console_severity' if cid.endswith('.3') else 'trap_severity')
            return ret('UNKNOWN' if val not in RANKS else 'PASS' if val==('critical' if cid.endswith('.3') else 'informational') else 'UNKNOWN','Niveau exact demandé par CIS; niveaux différents à arbitrer')
        if cid=='2.2.2':
            if log.get('buffered_enabled') is False:return ret('FAIL','Tampon désactivé')
            return ret('PASS' if log.get('buffered_enabled') is True and (log.get('buffer_size_bytes') or 0)>0 else 'UNKNOWN','Tampon actif avec taille positive; dimensionnement métier non vérifié')
        if cid=='2.3.1.4':
            servers=[x for x in nt.get('servers') or [] if x.get('association_type')!='peer']; keys=nt.get('authentication_keys') or []; trusted=nt.get('trusted_key_ids') or []; vals=[]
            for x in servers:
                key=x.get('authentication_key_id'); matches=[k for k in keys if k['key_id']==key]
                vals.append(True if key in trusted and len(matches)==1 and matches[0].get('secret_configured') is True else False if full else None)
            return ret(aggregate(vals,full),'Chaque serveur NTP doit référencer une clé définie et approuvée')
        if cid=='2.3.1.3':
            good=any(k.get('secret_configured') is True and k['key_id'] in (nt.get('trusted_key_ids') or []) for k in nt.get('authentication_keys') or [])
            return ret('PASS' if good else 'FAIL' if full else 'UNKNOWN','Clé NTP approuvée et définie')
        if cid=='2.4.1':
            loops=[i for i in interfaces if i.get('kind')=='loopback']; addressed=[i for i in loops if (i.get('ipv4') or {}).get('addresses')]
            return ret('FAIL' if len(loops)>1 else 'PASS' if full and len(addressed)==1 and all(i.get('kind') not in (None,'unknown') for i in interfaces) else 'FAIL' if full and not loops else 'UNKNOWN','Une seule loopback adressée; cardinalité sur inventaire couvert')
        if cid=='2.4.2':
            protocols={x['protocol'] for x in (a.get('servers') or [])+(a.get('server_groups') or [])}; vals=[]
            for p in protocols:
                if p not in ('radius','tacacs'):vals.append(None);continue
                name=a.get(p+'_source_interface'); found=[i for i in interfaces if i['name']==name]
                vals.append(True if len(found)==1 and found[0].get('kind')=='loopback' else False if full else None)
            return ret(aggregate(vals,full),'Source Loopback pour chaque protocole AAA distant')
        if cid in ('2.2.7','2.4.3','2.4.4') and status=='FAIL' and not full:return ret('UNKNOWN','Référence interface non résolue dans inventaire partiel')
        if cid=='3.1.3':
            return ret('FAIL' if any(i.get('kind')=='tunnel' for i in interfaces) else 'PASS' if full and interfaces and all(i.get('kind') not in (None,'unknown') for i in interfaces) else 'UNKNOWN','Inventaire des interfaces Tunnel')
        if cid=='3.1.4':return ret('UNKNOWN','Liste des interfaces soumises à uRPF nécessaire')
        if cid.startswith('3.3.'):
            chains=rt.get('key_chains') or []
            named=[p for p in rt.get('eigrp') or [] if p.get('mode')=='named']
            afs=[af for p in named for af in p.get('address_families') or [] if af.get('afi')=='ipv4']
            classic=[x for x in rt.get('eigrp_interfaces') or [] if x.get('afi')=='ipv4']
            rip=[x for x in rt.get('interface_authentication') or [] if x.get('protocol')=='rip']
            for p in rt.get('rip') or []:
                for q in [p]+(p.get('address_families') or []):rip.extend(q.get('interface_settings') or [])
            def chain(name,level=1):
                matches=[c for c in chains if c['name']==name]
                if len(matches)!=1:return None
                keys=matches[0].get('keys') or []
                if level==1:return True
                if level==2:return True if keys else False if full else None
                v=aggregate([k.get('secret_configured') for k in keys],full); return True if v=='PASS' else False if v=='FAIL' else None
            if cid in ('3.3.1.1','3.3.1.2','3.3.1.3','3.3.3.1','3.3.3.2','3.3.3.3'):
                objs=([x for af in afs for x in af.get('interface_settings') or []]+classic) if cid.startswith('3.3.1.') else rip
                refs=[(x.get('authentication') or {}).get('key_chain_reference') for x in objs]
                vals=[chain(n,int(cid[-1])) if n else None for n in refs]
                return ret(aggregate(vals,full),'Chaînes associées au protocole, non aux autres processus')
            if cid=='3.3.1.4':
                return ret('PASS' if full and named and all(any(af.get('afi')=='ipv4' and af.get('autonomous_system') for af in p.get('address_families') or []) for p in named) else 'UNKNOWN','AF IPv4 et AS pour chaque processus nommé')
            if cid=='3.3.1.5':
                return ret(aggregate([True if sum(x['interface']=='default' for x in af.get('interface_settings') or [])==1 else None for af in afs],full),'Bloc default unique par AF IPv4')
            if cid in ('3.3.1.6','3.3.1.7','3.3.1.8','3.3.1.9','3.3.3.4','3.3.3.5'):
                field='key_chain_reference' if cid.endswith(('.6','.8','.4')) else 'method'; vals=[]
                def check(auth):
                    marker='key_chain_setting' if field=='key_chain_reference' else 'mode_setting'
                    if auth.get(marker)=='removed':return None
                    val=auth.get(field)
                    if val is None:return None
                    if field=='key_chain_reference':return chain(val)
                    if cid=='3.3.3.5':return val=='message_digest' and str(auth.get('algorithm') or auth.get('native_method') or '').lower()=='md5'
                    return val=='md5'
                if cid in ('3.3.1.6','3.3.1.7'):
                    for p in named:
                        for af in p.get('address_families') or []:
                            if af.get('afi')!='ipv4':continue
                            for x in af.get('interface_settings') or []:
                                if x['interface']=='default':vals.append(check(x.get('authentication') or {}));continue
                                ob=observe_inheritance(doc,ctx,protocol='eigrp',scope=dict(process=p['name'],afi=af['afi'],safi=af.get('safi'),network_instance=af.get('network_instance'),autonomous_system=af['autonomous_system'],interface=x['interface']),parameter=field,local_scope_verified=full)
                                vals.append((chain(ob.effective_value) if field=='key_chain_reference' else ob.effective_value=='md5') if ob.status in ('LOCAL_OBSERVED','INHERITED_OBSERVED') else None)
                else:
                    objs=classic if cid.startswith('3.3.1.') else rip
                    vals=[check(x.get('authentication') or {}) for x in objs]
                return ret(aggregate(vals,full),'Authentification du protocole; couverture des interfaces et héritage nécessaires')
            if cid=='3.3.2.1':
                areas=[x for p in rt.get('ospf') or [] for x in p.get('areas') or []]; vals=[]
                for x in areas:
                    au=x.get('authentication') or {}; m=au.get('method');vals.append(None if m is None or au.get('mode_setting')=='removed' else m=='message_digest')
                return ret(aggregate(vals,full),'Authentification explicite des zones OSPF')
            if cid=='3.3.2.2':
                objs=[x for x in rt.get('interface_authentication') or [] if x.get('protocol')=='ospf']; vals=[]
                for x in objs:
                    keys=(x.get('authentication') or {}).get('keys') or []
                    vals.append(True if any(k.get('kind')=='message_digest' and str(k.get('algorithm') or '').lower()=='md5' and k.get('secret_configured') is True and k.get('local_setting')!='removed' for k in keys) else None)
                return ret(aggregate(vals,full),'Clés MD5 OSPF par interface; couverture attestée nécessaire')
            if cid=='3.3.4.1':
                vals=[]
                for p in rt.get('bgp') or []:
                    if p.get('address_families'):vals.append(None)
                    for n in p.get('neighbors') or []:
                        if n.get('kind')=='group':continue
                        ob=observe_inheritance(doc,ctx,protocol='bgp',scope=dict(local_as=p['local_as'],network_instance=p.get('network_instance'),peer=n['peer']),parameter='secret_configured',local_scope_verified=full)
                        vals.append(ob.effective_value if ob.status in ('LOCAL_OBSERVED','INHERITED_OBSERVED') else None)
                return ret(aggregate(vals,full),'Mot de passe BGP direct ou hérité dans le même AS/VRF; AF avancées différées')
            return ret('UNKNOWN','Périmètre routage non résolu')
        if cid in SCALAR or cid in EXIST:
            if cid.startswith('1.1.') and a.get('enabled') is False:return ret('FAIL','AAA explicitement désactivé')
            if cid=='2.1.1.1.1' and s['identity'].get('hostname')=='Router':return ret('UNKNOWN','Hostname générique Router; politique de nommage à vérifier')
            if status=='FAIL' and cid in EXIST and not full:return ret('UNKNOWN','Absence ou objet incomplet; preuve insuffisante')
            if status=='UNKNOWN' and full and cid in {'1.3.1','1.3.2','1.3.3','1.4.1','2.2.4','2.2.6','2.3.1.2','2.3.2'}:
                return ret('FAIL','Exigence non démontrée dans inventaire attesté')
            return status,reason,paths,origin
        if cid=='1.1.4' and status=='PASS' and len(byline('con'))==1 and byline('con')[0]['name'].lower() in ('con 0','console 0'):
            return status,reason,paths,origin
        if cid in ('1.2.1','1.2.3','1.1.4','1.1.5','1.1.6','1.5.9'):
            return ('UNKNOWN' if status=='PASS' and not full else status),reason,paths,origin
        if cid in ('1.5.1','1.5.8','2.2.7','2.4.3','2.4.4'):return status,reason,paths,origin
        return ret('UNKNOWN','Prédicat non arbitré: '+status)
    for cid in reg.ids():
        full=cid in covered; er=evidence['controls'][cid]; app=er['applicability']['status']; obs=er['observations']
        if cid in aaa:r=aaa[cid]
        elif cid.startswith('1.'):r=old._first_family(doc,cid,False,deps)
        elif cid.startswith('2.'):r=old._second_family(doc,cid,False)
        else:r=old._third_family(doc,cid,False)
        status,reason,paths,origin=decide(cid,r,full)
        fact=facts.get(FACTS.get(cid,('',None))[0],{})
        if app=='CONFLICT' or any(o['status']=='CONFLICT' for o in obs) or fact.get('status') in ('CONFLICT','CONFLICT_OR_INVALID') or (cid.startswith('1.5.') and sn.get('enabled') is False and any(sn.get(k) for k in ('communities','hosts','groups','users'))):
            status,reason,origin='UNKNOWN','Preuves contradictoires','CONFLICT'
        elif app=='NOT_APPLICABLE':status,reason,origin='NOT_APPLICABLE','Périmètre attesté et exception revue','ATTESTED_SCOPE'
        elif app!='APPLICABLE':status,reason,origin='UNKNOWN','Applicabilité non établie','SCOPE_UNDETERMINED'
        elif fact.get('status')=='OBSERVED':
            # For facts not represented by a scalar observation, reconcile the explicit IR too.
            ssh=s['management']['ssh']; config={'2.1.1.1.3':ssh.get('rsa_modulus_bits'),'2.1.1.1.4':ssh.get('timeout_seconds'),'2.1.1.1.5':ssh.get('authentication_retries'),'2.1.1.2':ssh.get('version'),'2.2.1':log.get('enabled')}.get(cid)
            if config is not None and str(config)!=str(fact['value']):status,reason,origin='UNKNOWN','Fait opérationnel en contradiction avec IR','CONFLICT'
            else:status='PASS' if FACTS[cid][1](fact['value']) else 'FAIL';reason='Fait opérationnel validé par résolveur';origin='OPERATIONAL'
        elif any(o['status']=='ATTESTED_DEFAULT_OBSERVED' for o in obs):
            o=next(o for o in obs if o['status']=='ATTESTED_DEFAULT_OBSERVED'); value=o['effective_value']
            status='PASS' if (0<value<=60 if cid=='2.1.1.1.4' else value==('critical' if cid=='2.2.3' else 'informational')) else 'FAIL';reason='Défaut approuvé pour ce snapshot';origin='ATTESTED_DEFAULT'
        if status not in VERDICTS:raise ValueError('Invalid verdict')
        out.append(dict(cis_id=cid,title=reg.get(cid)['title'],status=status,reason=reason,ir_paths=paths,evidence_origin=origin,applicability=app,inventory_attested=full,historical_predicate_status=r['status']))
    return dict(mode='DIRECT_CLI_REVIEW',snapshot_sha256=digest(doc),partial_config=partial_config,automatic_application=False,verdict_changes_authorized=False,attestation_authenticated=False,controls=out,manual_controls=sorted(MANUAL),counts={v:sum(x['status']==v for x in out) for v in sorted(VERDICTS)})

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__); g=p.add_mutually_exclusive_group(required=True); g.add_argument('--ir',type=Path);g.add_argument('--config',type=Path);p.add_argument('--mode',choices=['partial','complete','both'],default='both');p.add_argument('--out',type=Path,required=True)
    for n in ('attestation','defaults','operational'):p.add_argument('--'+n,type=Path)
    a=p.parse_args(argv)
    def load(p):return json.loads(p.read_text(encoding='utf-8-sig')) if p else None
    if a.config:
        from cli import normalize
        ir=normalize(a.config.read_text(encoding='utf-8-sig'))
    else:ir=load(a.ir)
    result={m:run(ir,partial_config=m=='partial',attestation=load(a.attestation),defaults=load(a.defaults),operational=load(a.operational)) for m in ('partial','complete') if a.mode in (m,'both')}
    a.out.mkdir(parents=True,exist_ok=False)
    for m,r in result.items():
        (a.out/(m+'.json')).write_text(json.dumps(r,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
        with (a.out/(m+'.csv')).open('x',encoding='utf-8',newline='') as f:
            w=csv.DictWriter(f,fieldnames=list(r['controls'][0]));w.writeheader();w.writerows(r['controls'])
        print(m,json.dumps(r['counts']))
    return 0
if __name__=='__main__':raise SystemExit(main())
