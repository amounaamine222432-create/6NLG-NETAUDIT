"""Phase 3 only: evidence-backed measured criteria and explicit human review.
No mutation of the canonical IR, no changes to strict/conditional predicates.
"""
from collections import Counter
from datetime import datetime, timezone
import hashlib,json
from cisco_defaults.registry import Registry

# A measure is a factual value, not a verdict. Lists require complete coverage.
# Shared facts are deliberately mapped to all relevant UNKNOWN controls.
MEASURES={}
def add(key, ids, kind, description, test):
    MEASURES[key]=(tuple(ids),kind,description,test)
add('aaa_enabled', ['1.1.2','1.1.3','1.1.4','1.1.6',*[f'1.1.{i}' for i in range(7,12)]], 'bool','AAA global effectivement actif (false prouve la violation des exigences AAA dépendantes ; true seul ne suffit pas)',lambda v:None if v else False)
add('local_privileges',['1.2.1'],'ints','Niveaux de privilège de tous les comptes locaux (inventaire complet)',lambda v:all(x==1 for x in v) if v else None)
add('local_secret_types',['1.4.3'],'strings','Types de credentials de tous les comptes locaux : secret ou password, sans valeur secrète',lambda v:all(x=='secret' for x in v) if v else None)
add('vty_ssh_only',['1.2.2'],'bool','Toutes les lignes VTY effectives autorisent exclusivement SSH',lambda v:v)
add('console_timeouts',['1.2.7'],'ints','Timeouts effectifs des lignes console, secondes',lambda v:all(0<x<=600 for x in v) if v else None)
add('vty_timeouts',['1.2.9','1.2.10'],'ints','Timeouts effectifs de toutes les plages VTY, secondes',lambda v:all(0<x<=600 for x in v) if v else None)
add('aux_timeouts',['1.2.6'],'ints','Timeouts effectifs des lignes AUX présentes, secondes',lambda v:all(0<x<=600 for x in v) if v else None)
add('tty_timeouts',['1.2.8'],'ints','Timeouts effectifs des lignes TTY présentes, secondes',lambda v:all(0<x<=600 for x in v) if v else None)
add('snmp_private_present',['1.5.2'],'bool','Présence de la communauté interdite private dans inventaire complet (sans révéler les secrets)',lambda v:not v)
add('snmp_public_present',['1.5.3'],'bool','Présence de la communauté interdite public dans inventaire complet',lambda v:not v)
add('snmp_rw_present',['1.5.4'],'bool','Présence de communautés avec accès RW',lambda v:not v)
add('rsa_bits',['2.1.1.1.3'],'int','Taille en bits de la clé RSA effectivement utilisée par SSH',lambda v:v>=2048)
add('ssh_timeout',['2.1.1.1.4'],'int','Timeout SSH effectif en secondes',lambda v:0<v<=60)
add('ssh_retries',['2.1.1.1.5'],'int','Nombre de tentatives SSH effectif',lambda v:0<v<=3)
add('ssh_version',['2.1.1.2'],'strings','Versions SSH effectivement autorisées (ex. ["2"] ou ["1","2"])',lambda v:v==['2'] if v else None)
for key,cid in [('cdp_enabled','2.1.2'),('bootp_enabled','2.1.3'),('pad_enabled','2.1.8'),('source_route_enabled','3.1.1')]:
    add(key,[cid],'bool','État effectif du service '+key+' (true=actif)',lambda v:not v)
add('logging_enabled',['2.2.1'],'bool','Journalisation syslog effectivement activée',lambda v:v)
add('logging_buffer_bytes',['2.2.2'],'int','Taille effective du tampon actif, 0 si désactivé ; seuil métier à traiter en revue',lambda v:False if v==0 else None)
add('logging_console',['2.2.3'],'severity','Niveau effectif de journalisation console',lambda v:True if v=='critical' else None)
add('logging_trap',['2.2.5'],'severity','Niveau effectif de journalisation trap',lambda v:True if v=='informational' else None)
add('ntp_auth_enabled',['2.3.1.1'],'bool','Authentification NTP effectivement activée',lambda v:v)
SEVERITIES={'emergencies','alerts','critical','errors','warnings','notifications','informational','debugging','disabled'}
def valid_value(kind,v):
    if kind=='bool':return type(v) is bool
    if kind=='int':return type(v) is int and 0<=v<=2**31-1
    if kind=='ints':return isinstance(v,list) and len(v)<=4096 and all(type(x) is int and 0<=x<=2**31-1 for x in v)
    if kind=='strings':return isinstance(v,list) and len(v)<=4096 and all(isinstance(x,str) and x in {'secret','password','1','2'} for x in v)
    if kind=='severity':return isinstance(v,str) and v in SEVERITIES
    return False

def questions(unknown):
    reg=Registry();ids=set(unknown);out=[]
    for key,(targets,kind,description,_) in MEASURES.items():
        covered=sorted(ids.intersection(targets))
        if covered:out.append(dict(id='measure:'+key,kind='measure',question=description+' ; type '+kind+' ; référence de preuve et couverture obligatoires.',controls=covered,exception_candidates=[]))
    for cid in unknown:
        r=reg.get(cid)
        out.append(dict(id='expert:'+cid,kind='expert',question='Revue humaine documentée si la preuve automatique ne suffit pas. '+r['cis_condition']+' | '+r['verdicts']['FAIL'],controls=[cid],exception_candidates=[]))
    return out

def _text(v,limit):return isinstance(v,str) and 0<len(v.strip())<=limit

def _entry(e, fields):
    if not isinstance(e,dict) or set(e)!=set(fields) or not _text(e['reference'],500) or not _text(e['observation'],2000) or e['coverage'] is not True:
        raise ValueError('Preuve documentaire incomplète')

SCALAR_PATHS={'aaa_enabled':('aaa','enabled'),'ssh_timeout':('management','ssh','timeout_seconds'),'ssh_retries':('management','ssh','authentication_retries'),'cdp_enabled':('ip_services','cdp_global_enabled'),'bootp_enabled':('ip_services','bootp_server_enabled'),'pad_enabled':('ip_services','pad_service_enabled'),'source_route_enabled':('ip_services','source_routing'),'logging_enabled':('logging','enabled'),'logging_console':('logging','console_severity'),'logging_trap':('logging','trap_severity'),'ntp_auth_enabled':('ntp','authentication_enabled')}

def apply_findings(report, plan, measurements, expert, reviewer, evidence_reference, ir=None):
    """Apply only to baseline UNKNOWN. Explicit expert outcomes are never labelled automatic.
    Conflicting evidence leaves UNKNOWN. Determinate previous results are not silently overwritten.
    """
    if not isinstance(measurements,dict) or not isinstance(expert,dict):raise ValueError('Objets de preuves invalides')
    if (measurements or expert) and not (_text(reviewer,500) and _text(evidence_reference,500)):raise ValueError('Auteur et preuve requis')
    allowed={q['id']:q for q in plan['questions']}; candidates={}; conflicts=set(); reg=Registry()
    def propose(cid,passed,entry,origin,key):
        if passed is None:return
        candidates.setdefault(cid,[]).append(dict(status='PASS' if passed else 'FAIL',origin=origin,key=key,reference=entry['reference'],observed_value=entry.get('value') if origin=='DOCUMENT_MEASUREMENT' else entry['criterion_satisfied'],observation_sha256=hashlib.sha256(entry['observation'].encode()).hexdigest()))
    for key,e in measurements.items():
        if 'measure:'+key not in allowed:raise ValueError('Mesure hors audit')
        _entry(e,('value','coverage','reference','observation'))
        targets,kind,_,test=MEASURES[key];v=e['value']
        if not valid_value(kind,v):raise ValueError('Type de mesure invalide')
        if key=='local_secret_types' and any(x not in ('secret','password') for x in v):raise ValueError('Type de credential invalide')
        if key=='ssh_version' and (any(x not in ('1','2') for x in v) or len(v)!=len(set(v))):raise ValueError('Versions SSH invalides')
        if key=='local_privileges' and any(x>15 for x in v):raise ValueError('Privilège invalide')
        observed=(ir or {}).get('system',{})
        for part in SCALAR_PATHS.get(key,()):observed=observed.get(part) if isinstance(observed,dict) else None
        if key in SCALAR_PATHS and observed is not None and observed!=v:
            conflicts.update(allowed['measure:'+key]['controls']);continue
        for cid in allowed['measure:'+key]['controls']:propose(cid,test(v),e,'DOCUMENT_MEASUREMENT',key)
    for cid,e in expert.items():
        if 'expert:'+cid not in allowed:raise ValueError('Revue hors audit')
        _entry(e,('criterion_satisfied','applicable','coverage','reference','observation'))
        if e['applicable'] is not True or type(e['criterion_satisfied']) is not bool:raise ValueError('Critère expert booléen requis')
        propose(cid,e['criterion_satisfied'],e,'HUMAN_REVIEWED_CRITERION',cid)
    for row in report['controls']:
        cid=row['cis_id'];cs=candidates.get(cid,[]);row['documentary_evidence']=cs
        if cid in conflicts:
            row.update(after='UNKNOWN',origin='DOCUMENT_CONFLICT',source='DOCUMENT_CONFLICT',reason='Mesure contraire à une valeur explicite de l’IR');continue
        if not cs:continue
        values={x['status'] for x in cs}
        if row['origin']=='CONFLICT' or len(values)!=1 or (row['after']!='UNKNOWN' and row['after'] not in values):
            row.update(after='UNKNOWN',origin='DOCUMENT_CONFLICT',source='DOCUMENT_CONFLICT',reason='Contradiction documentaire : revue nécessaire');continue
        if row['after']!='UNKNOWN':continue
        if row['origin']=='SCOPE_UNDETERMINED' and not any(x['origin']=='HUMAN_REVIEWED_CRITERION' for x in cs):continue
        x=next((x for x in cs if x['origin']=='DOCUMENT_MEASUREMENT'),cs[0]);row.update(after=x['status'],origin=x['origin'],source=x['origin'],reason=('Mesure déclarée évaluée : ' if x['origin']=='DOCUMENT_MEASUREMENT' else 'Critère évalué par le réviseur humain : ')+x['key'],conditional_source=x['reference'],assumptions=['preuve documentaire déclarée, non authentifiée','couverture attestée par le réviseur'])
    report['after_counts']={k:sum(x['after']==k for x in report['controls']) for k in report['before_counts']}
    report['transitions']=dict(Counter(x['before']+'->'+x['after'] for x in report['controls']))
    report['resolved']=sum(x['before']=='UNKNOWN' and x['after']!='UNKNOWN' for x in report['controls']);report['new_unknown']=sum(x['before']!='UNKNOWN' and x['after']=='UNKNOWN' for x in report['controls'])
    report['remaining_unknown']=[x['cis_id'] for x in report['controls'] if x['after']=='UNKNOWN']
    report['documentary_summary']={k:sum(x['origin']==k for x in report['controls']) for k in ('DOCUMENT_MEASUREMENT','HUMAN_REVIEWED_CRITERION','DOCUMENT_CONFLICT')}
    report['limitations'].append('Mesures et revues humaines déclarées : authenticité et exactitude non vérifiées ; revue humaine distincte de l’automatisation. Les preuves brutes ne sont pas conservées dans ce rapport.')
    return report
