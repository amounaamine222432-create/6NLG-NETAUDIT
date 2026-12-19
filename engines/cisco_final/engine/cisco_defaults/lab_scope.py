"""Opt-in, fixture-bound synthetic laboratory assessment; never strict evidence."""
from .cli_review_v3 import digest
from .integration_contract import VERDICTS
from ipaddress import IPv4Network
from .snmp_lab import assess, IDS

TARGET={'1.1.5','1.2.4','1.2.8',*[f'1.5.{n}' for n in range(5,11)],'2.1.1.1.3','2.4.2','2.4.4','3.1.4'} | IDS
def apply(doc, report, profile, evaluate):
    if profile.get('synthetic') is not True or profile.get('snapshot_sha256') != digest(doc):
        raise ValueError('Synthetic profile must be bound to the exact IR')
    att, op, policy = (profile[k] for k in ('attestation','operational','policy'))
    if policy.get('synthetic') is not True or any(x.get('snapshot_sha256')!=digest(doc) for x in (att,op)) or not str(att.get('reviewer','')).startswith('SYNTHETIC_'):
        raise ValueError('Invalid synthetic evidence binding')
    sim=evaluate(doc,partial_config=False,attestation=att,operational=op)
    sr={r['cis_id']:r for r in sim['controls']}
    def scoped(cid):
        if cid in IDS:return assess(doc,policy,cid)
        if cid=='1.2.4':
            net=IPv4Network(policy['management_subnet']); lines=[x for x in doc['system']['management']['lines'] if x['name'].startswith('vty ')]
            acl=[a for a in doc['security']['acls'] if a['name']=='ACL-MANAGEMENT' and a.get('family')=='ipv4']
            if sorted(x['name'] for x in lines)!=['vty 0 4','vty 5 15'] or not all(x.get('access_list')=='ACL-MANAGEMENT' for x in lines) or len(acl)!=1:return None
            e=acl[0]['entries']; expected=[('permit',{'kind':'wildcard','address':str(net.network_address),'wildcard_mask':str(net.hostmask)}),('deny',{'kind':'any','address_family':None})]
            if len(e)==2 and [(x['action'],x['source']) for x in e]==expected and all(not x.get(k) for x in e for k in ('protocol','destination','source_port','destination_port','unparsed_clauses','tcp_established')) and e[0]['sequence']==10 and e[1]['sequence']==20:return 'PASS','ACL IPv4 standard entrante, sources conformes au périmètre laboratoire supposé'
        if cid=='3.1.4':
            names=policy.get('urpf_interfaces',[]); interfaces=[x for x in doc['interfaces'] if x['name'] in names]
            if names and len(set(names))==len(names)==len(interfaces) and all(x.get('urpf_enabled') is True and x.get('urpf_mode')=='rx' and not any(x.get(k) for k in ('urpf_acl','urpf_allow_default','urpf_allow_self_ping')) for x in interfaces):return 'PASS','uRPF strict sur toutes les interfaces exigées par le périmètre laboratoire supposé'
        return None
    for r in report['controls']:
        cid=r['cis_id']; s=sr[cid]
        if r['status']!='UNKNOWN' or r['evidence_origin']=='CONFLICT':continue
        if s['evidence_origin']=='CONFLICT' or (s['status']!='UNKNOWN' and r['conditional_status'] not in ('UNKNOWN',s['status'])):
            r.update(conditional_status='UNKNOWN',conditional_reason='Conflit entre hypothèses et preuves simulées',conditional_source='SYNTHETIC_LAB_CONFLICT',conditional_only=True,assumptions=['Données simulées; conflit non résolu']);continue
        if cid not in TARGET or r['conditional_status']!='UNKNOWN':continue
        v=None
        if s['status']!='UNKNOWN':v=(s['status'],s['reason']); origin='SYNTHETIC_LAB_'+s['evidence_origin']
        else:v=scoped(cid);origin='SYNTHETIC_LAB_POLICY'
        if v:r.update(conditional_status=v[0],conditional_reason=v[1],conditional_source=origin,conditional_only=True,assumptions=['running-config déclaré complet','Périmètre et captures simulés, non vérifiés indépendamment'])
    report.update(synthetic_lab=True,conditional_counts={v:sum(r['conditional_status']==v for r in report['controls']) for v in sorted(VERDICTS)},conditional_changes=sum(r['conditional_only'] for r in report['controls']))
    return report
