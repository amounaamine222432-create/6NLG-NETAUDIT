"""Complementary review: never edit the canonical IR or the validated engine."""
import hashlib,json
from collections import Counter
from datetime import datetime,timezone
from cisco_defaults.integration_contract import prepare_snapshot,VERDICTS
from cisco_defaults.cli_review_v3 import digest,COVERAGE
from cisco_defaults.registry import Registry
from cisco_defaults.verdicts_final import run
from cisco_defaults.applicability_resolver import LINE,ROUTING,CONDITIONAL
from cisco_defaults.evidence_resolver import COMMANDS,observe_evidence
from audit_cli import check
SCOPE={**LINE,**ROUTING,'1.5.1':'snmp_required','1.5.9':'snmp_groups','1.5.10':'snmp_users','2.4.2':'aaa_remote','2.4.4':'tftp','3.1.4':'urpf'}
OP={'2.1.1.1.3':'show crypto key mypubkey rsa','2.1.1.1.4':'show ip ssh','2.1.1.1.5':'show ip ssh','2.1.1.2':'show ip ssh','2.2.1':'show logging','1.5.10':'show snmp user'}
for cid in LINE: OP[cid]='show line'
REVIEW_HINTS={'1.2.4':'Fournir les réseaux administrateurs autorisés et la politique ACL attendue (revue manuelle).','1.2.5':'Fournir les plages VTY effectives et ACL entrantes, sans déduire leur politique métier.','1.5.2':'Confirmer la classification de la communauté interdite private, sans divulguer de secret.','1.5.3':'Confirmer la classification de la communauté interdite public, sans divulguer de secret.','1.5.6':'Fournir la politique d’accès SNMP autorisée et les ACL associées.','1.5.10':'Fournir un inventaire SNMPv3 expurgé, incluant les algorithmes de chiffrement.','3.1.4':'Préciser les interfaces soumises à uRPF et les preuves de configuration, revue de périmètre.','1.1.6':'Fournir les lignes VTY effectives, leur ordre et les méthodes AAA associées.','1.2.2':'Fournir les transports effectifs des lignes VTY et les plages sans chevauchement.'}
LABEL={'aux':'Le port AUX existe-t-il ?','tty':'Des lignes TTY existent-elles ?','snmp_required':'SNMP est-il requis par la politique ?','snmp_disabled':'SNMP est-il effectivement désactivé ?','snmp_groups':'Des groupes SNMPv3 existent-ils ?','snmp_users':'Des utilisateurs SNMPv3 existent-ils ?','aaa_remote':'AAA distant est-il utilisé ?','tftp':'TFTP est-il utilisé ?','urpf':'Existe-t-il un périmètre uRPF applicable ?'}
def baseline(ir,complete=True,defaults=False):
    r=run(ir,partial_config=not complete,declare_complete=complete,assume_ios15_defaults=defaults);check(r);return r

def questionnaire(ir,complete=True,defaults=False):
    doc=prepare_snapshot(ir);r=baseline(doc,complete,defaults)
    return questionnaire_from_report(r)

def questionnaire_from_report(r):
    check(r);complete=r['completeness_declared'];defaults=r['ios15_defaults_assumed'];q={};reg=Registry()
    def add(key,kind,text,cid):
        item=q.setdefault(key,dict(id=key,kind=kind,question=text,controls=[]));item['controls'].append(cid)
    for x in r['controls']:
        if x['conditional_status']!='UNKNOWN':continue
        cid=x['cis_id']; scope=SCOPE.get(cid)
        if scope:add('scope:'+scope,'scope',LABEL.get(scope,'Le protocole '+scope+' est-il présent dans le périmètre ?'),cid)
        if cid.startswith('1.5.') and cid in CONDITIONAL and cid!='1.5.1':add('scope:snmp_disabled','scope',LABEL['snmp_disabled'],cid)
        if cid in OP:add('output:'+OP[cid],'output','Fournir '+OP[cid]+' (sortie expurgée).',cid)
        if cid in COVERAGE and complete:add('inventory:'+cid,'inventory','Confirmer après revue la couverture de l’inventaire IR pour '+cid+' : '+x['title'],cid)
        # Every UNKNOWN has a documented fallback, not an invented predicate.
        add('review:'+cid,'review',x['title']+' — '+x['conditional_reason']+' ; '+REVIEW_HINTS.get(cid,'Vérifier les données IR et le référentiel : '+', '.join(reg.get(cid)['ir_paths'])+'.'),cid)
    if any(z['kind']=='output' for z in q.values()):q['output:show version']=dict(id='output:show version',kind='output',question='Fournir show version pour rattacher les sorties au hostname.',controls=sorted({c for z in q.values() if z['kind']=='output' for c in z['controls']}))
    for z in q.values():
        z['controls']=sorted(set(z['controls']));z['exception_candidates']=[c for c in z['controls'] if c in CONDITIONAL] if z['kind']=='scope' else []
    return dict(snapshot_sha256=r['snapshot_sha256'],complete=complete,defaults=defaults,unknown=r['conditional_counts']['UNKNOWN'],questions=list(q.values()),manual_controls=r['manual_controls'],instructions='Les réponses sont déclaratives, non authentifiées. Ne jamais fournir de secrets. Une revue de règle est une note, pas un verdict.')

def template(q):
    return dict(snapshot_sha256=q['snapshot_sha256'],reviewer='',evidence_reference='',collected_at='',scope={},inventory=[],approved_exceptions=[],outputs={},notes={})

def review(ir,answers,complete=True,defaults=False,now=None):
    doc=prepare_snapshot(ir); q=questionnaire(doc,complete,defaults); base=baseline(doc,complete,defaults)
    if not isinstance(answers,dict) or set(answers)!=set(template(q)) or answers['snapshot_sha256']!=q['snapshot_sha256']:raise ValueError('Réponses non liées au snapshot ou champs invalides')
    for k in ('reviewer','evidence_reference','collected_at'):
        if not isinstance(answers[k],str) or len(answers[k])>500:raise ValueError('Champ texte invalide')
    allowed={z['id']:z for z in q['questions']};scope=answers['scope'];inv=answers['inventory'];exc=answers['approved_exceptions'];outputs=answers['outputs'];notes=answers['notes']
    if not isinstance(scope,dict) or any('scope:'+k not in allowed or type(v) is not bool for k,v in scope.items()):raise ValueError('Périmètre invalide')
    if not isinstance(inv,list) or any(not isinstance(c,str) or 'inventory:'+c not in allowed for c in inv) or len(set(inv))!=len(inv):raise ValueError('Inventaire invalide')
    allowed_exc={c for k in scope for c in allowed['scope:'+k]['exception_candidates']}
    if not isinstance(exc,list) or any(not isinstance(c,str) or c not in allowed_exc for c in exc) or len(set(exc))!=len(exc):raise ValueError('Exceptions non revues ou hors périmètre')
    if not isinstance(outputs,dict) or any(k not in COMMANDS or 'output:'+k not in allowed or not isinstance(v,str) or len(v)>65536 for k,v in outputs.items()):raise ValueError('Sortie opérationnelle invalide')
    if not isinstance(notes,dict) or any('review:'+k not in allowed or not isinstance(v,str) or len(v)>2000 for k,v in notes.items()):raise ValueError('Note invalide')
    if (scope or inv or exc or outputs or notes) and not all(answers[k].strip() for k in ('reviewer','evidence_reference')):raise ValueError('Auteur et référence de preuve obligatoires')
    att=dict(snapshot_sha256=digest(doc),reviewer=answers['reviewer'],evidence_reference=answers['evidence_reference'],verified_scope=scope,verified_inventory=inv,approved_exceptions=exc) if scope or inv or exc else None
    opts=dict(partial_config=not complete,declare_complete=complete,assume_ios15_defaults=defaults,attestation=att)
    contextual=run(doc,**opts);check(contextual)
    operational=None; observation=None
    if outputs:
        collected=datetime.fromisoformat(answers['collected_at']);observation=observe_evidence(doc,outputs,collected_at=collected,now=now)
        operational=run(doc,**opts,operational=dict(snapshot_sha256=digest(doc),collected_at=answers['collected_at'],outputs=outputs),now=now);check(operational)
    rows=[]; before={r['cis_id']:r for r in base['controls']}; op={r['cis_id']:r for r in operational['controls']} if operational else {}
    for x in contextual['controls']:
        cid=x['cis_id']; old=before[cid]; new=x; source='ADMIN_ATTESTATION_OR_STATIC'; field='conditional_status'; reason='conditional_reason'
        # Operational run disables static conditional inference globally in v1.0.0.
        # Only use operational verdicts or conflicts from the supported facts;
        # keep the separately evaluated contextual report for everything else.
        y=op.get(cid)
        if y and cid in OP and y['evidence_origin'] in ('OPERATIONAL','CONFLICT'):
            new=y;source='OPERATIONAL_OR_CONFLICT';field='status';reason='reason'
        elif not att:source='STATIC_REFERENCE'
        rows.append(dict(cis_id=cid,title=x['title'],before=old['conditional_status'],after=new[field],strict_before=old['status'],strict_after=new['status'],origin=new['evidence_origin'],source=source,reason=new[reason],assumptions=new['assumptions'],conditional_source=new['conditional_source'],note_recorded=cid in notes))
    counts=lambda field:{v:sum(x[field]==v for x in rows) for v in sorted(VERDICTS)}
    return dict(snapshot_sha256=digest(doc),reviewer=answers['reviewer'],evidence_reference=answers['evidence_reference'],attestation_authenticated=False,scope=scope,inventory=inv,approved_exceptions=exc,output_sha256={k:hashlib.sha256(v.encode()).hexdigest() for k,v in outputs.items()},notes_ids=sorted(notes),notes_sha256={k:hashlib.sha256(v.encode()).hexdigest() for k,v in notes.items()},collected_at=answers['collected_at'] if outputs else None,operational_observations=observation,before_counts=counts('before'),after_counts=counts('after'),transitions=dict(Counter(x['before']+'->'+x['after'] for x in rows)),resolved=sum(x['before']=='UNKNOWN' and x['after']!='UNKNOWN' for x in rows),new_unknown=sum(x['before']!='UNKNOWN' and x['after']=='UNKNOWN' for x in rows),controls=rows,remaining_unknown=[x['cis_id'] for x in rows if x['after']=='UNKNOWN'],manual_controls=base['manual_controls'],baseline_report=base,contextual_report=contextual,operational_report=operational,limitations=['Déclarations non authentifiées; preuve documentaire à revoir.','Les notes ne changent aucun verdict.','Les sorties show line, show snmp user et autres inventaires ne sont pas entièrement évaluées automatiquement.','Aucune modification du routeur ni de l’IR.'])
