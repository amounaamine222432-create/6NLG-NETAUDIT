"""Presentation only. No evaluation or canonical data transformation."""
from html import escape
from collections import Counter

STATES=('PASS','FAIL','UNKNOWN','NOT_APPLICABLE')
CSS='''*{box-sizing:border-box}body{font:14px/1.55 system-ui,sans-serif;color:#183a50;background:#edf3f8;margin:0}main{max-width:1120px;margin:24px auto;padding:0 18px}header{background:#143c53;color:white;padding:28px;border-radius:14px}header small{color:#83e0d3;letter-spacing:1px}h1{margin:8px 0;font-size:30px}h2{font-size:19px;margin:0 0 12px}section{background:white;border:1px solid #dce5ee;border-radius:12px;padding:20px;margin:16px 0}table{border-collapse:collapse;width:100%;font-size:13px}th,td{padding:9px;border-bottom:1px solid #dce5ee;text-align:left;vertical-align:top;overflow-wrap:anywhere}th{background:#edf4f7}td{white-space:pre-wrap}.PASS{color:#087b60}.FAIL{color:#b32e40}.UNKNOWN{color:#93620e}.NOT_APPLICABLE{color:#627b8b}.metrics{display:flex;flex-wrap:wrap;gap:12px}.metric{flex:1;min-width:110px;background:#f0f6f8;border-radius:8px;padding:12px}.metric strong{display:block;font-size:26px}.bar{display:flex;height:18px;border-radius:8px;overflow:hidden;margin:10px 0}.bar span{display:block}.bar .PASS{background:#109578}.bar .FAIL{background:#c33951}.bar .UNKNOWN{background:#e4a535}.bar .NOT_APPLICABLE{background:#94aab9}.note{border-left:4px solid #169d90;padding:10px 14px;background:#eff8f7}.warning{border-left:4px solid #d59a35;padding:10px 14px;background:#fff6e4}details{margin:12px 0}summary{cursor:pointer;font-weight:700}footer{color:#607b8e;padding:12px}small{display:block}pre{white-space:pre-wrap;overflow-wrap:anywhere} @page{size:A4;margin:12mm}@media print{body{background:white;-webkit-print-color-adjust:exact;print-color-adjust:exact}main{margin:0;padding:0}header,section{border-radius:0}tr{break-inside:avoid}section{break-inside:auto}}'''
def e(v):
    if v is None:return '—'
    if isinstance(v,bool):return 'Oui' if v else 'Non'
    if isinstance(v,(list,tuple)):return ' ; '.join(e(x) for x in v) or '—'
    if isinstance(v,dict):return ' ; '.join(e(k)+': '+e(x) for k,x in v.items()) or '—'
    return escape(str(v),quote=True)
def table(headers,rows):
    return '<table><thead><tr>'+''.join('<th>'+e(x)+'</th>' for x in headers)+'</tr></thead><tbody>'+''.join('<tr>'+''.join('<td>'+e(x)+'</td>' for x in row)+'</tr>' for row in rows)+'</tbody></table>'
def section(title,body):return '<section><h2>'+e(title)+'</h2>'+body+'</section>'
def page(title,subtitle,body):return '<!doctype html><html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>'+e(title)+'</title><style>'+CSS+'</style></head><body><main><header><small>NETAUDIT / 6NLG × SUP’COM</small><h1>'+e(title)+'</h1><p>'+e(subtitle)+'</p></header>'+body+'<footer>Cisco IOS · Analyse statique et documentaire · Aucune certification de conformité.</footer></main></body></html>'
def metrics(c):return '<div class="metrics">'+''.join('<div class="metric '+k+'"><strong>'+e(c.get(k,0))+'</strong>'+e(k)+'</div>' for k in STATES)+'</div>'
def bar(c):
    n=sum(c.get(k,0) for k in STATES)
    return '<div class="bar" aria-label="Répartition des verdicts">'+''.join('<span class="'+k+'" style="width:'+str(100*c.get(k,0)/n)+'%" title="'+k+' : '+str(c.get(k,0))+'"></span>' for k in STATES if n and c.get(k,0))+'</div>'
def matrix(t):return table(['Avant / Après',*STATES],[[a,*[t.get(a+' -> '+b,0) for b in STATES]] for a in STATES])
def flat(v,path=''):
    if v is None:return []
    if isinstance(v,dict):return [row for k,x in v.items() for row in flat(x,(path+' / ' if path else '')+str(k))]
    if isinstance(v,list):return [row for i,x in enumerate(v) for row in flat(x,(path+' / ' if path else '')+str(i))] if v else [(path,'Liste vide explicite')]
    return [(path,v)]
def observed(v):
    if isinstance(v,dict):return any(observed(x) for x in v.values())
    if isinstance(v,list):return bool(v)
    return v is not None and v!=''
def technical(ir,parsing,filename='',generated_at='',nat_diagnostics=(),command_groups=()):
    identity=ir.get('system',{}).get('identity',{}); host=identity.get('hostname') or filename
    counts=Counter(x.get('family') or 'Autre' for x in parsing.get('records',[]))
    body=section('Synthèse technique',table(['Indicateur','Valeur'],[['Enregistrements TTP',parsing.get('record_count',0)],['Lignes non reconnues',parsing.get('unmatched_count',0)],['Ambiguïtés',len(parsing.get('ambiguous_lines',[]))],['Interfaces',len(ir.get('interfaces') or [])]])+'<p class="note">Une ligne non reconnue ne prouve pas une erreur IOS. Les champs non observés sont masqués uniquement dans ce rapport.</p>')
    if counts:body+=section('Familles TTP observées',table(['Famille','Enregistrements'],counts.items()))
    if parsing.get('unmatched_lines'):body+=section('Lignes non reconnues',table(['Ligne','Famille'],[(x.get('line'),x.get('family')) for x in parsing['unmatched_lines']]))
    if parsing.get('ambiguous_lines'):body+=section('Ambiguïtés',table(['Ligne'],[[x] for x in parsing['ambiguous_lines']]))
    groups=[*ir.get('system',{}).items(),*ir.get('routing',{}).items(),*((k,v) for k,v in ir.items() if k not in ('system','routing','contract_version'))]
    for name,val in groups:
        if observed(val):body+=section({'identity':'Identité','management':'Administration et accès','ip_services':'Services IP','interface_authentication':'Authentification des interfaces','logging':'Journalisation','ospf':'OSPF','bgp':'BGP','eigrp':'EIGRP','rip':'RIP','snmp':'SNMP','aaa':'AAA','ntp':'NTP','security':'Sécurité et ACL'}.get(name,name.replace('_',' ').capitalize()),table(['Champ IR','Valeur observée'],flat(val)))
    if nat_diagnostics:body+=section('Dépendances NAT',table(['Ligne','Diagnostic','Référence','État','Remédiation'],[[x.get(k) for k in ('line','code','reference','status','remediation')] for x in nat_diagnostics]))
    if command_groups:body+=section('Commandes source reconnues et expurgées',''.join('<h3>'+e(g['title'])+'</h3>'+table(['Ligne','Commande'],[[x['line'],x['text']] for x in g['rows']]) for g in command_groups if g['rows']))
    return page('Rapport technique',str(host)+' · '+filename+' · '+generated_at,body)
def audit_report(audit,filename='',failures_only=False):
    rows=audit['automated'];c=Counter(x['status'] for x in rows);fail=[x for x in rows if x['status']=='FAIL'];unk=[x for x in rows if x['status']=='UNKNOWN']
    body=section('Synthèse',metrics(c)+bar(c)+'<p class="warning">'+e(audit.get('scope_warning',''))+' Aucun défaut constructeur supposé. Les verdicts conditionnels dépendent de la complétude déclarée.</p>')
    if fail:body+=section('Non-conformités et remédiations',table(['CIS','Contrôle','Justification','Remédiation'],[[x['cis_id'],x['title'],x['reason'],x.get('remediation')] for x in fail]))
    else:body+=section('Non-conformités','<p>Aucune non-conformité détectée dans les preuves disponibles. Cela ne démontre pas une conformité globale.</p>')
    if unk and not failures_only:body+=section('Informations manquantes',table(['CIS','Contrôle','Justification'],[[x['cis_id'],x['title'],x['reason']] for x in unk]))
    if not failures_only:body+=section('Annexe — contrôles exhaustifs',table(['CIS','Contrôle','Verdict','Strict','Justification','Preuves IR','Origine / hypothèses'],[[x['cis_id'],x['title'],x['status'],x.get('strict_status'),x['reason'],x.get('ir_paths'),[x.get('evidence_origin'),*(x.get('assumptions') or []),x.get('conditional_source')]] for x in rows]))
    body+=section('Périmètre','<p>Contrôles manuels exclus : '+e(audit.get('manual',[]))+'</p>')
    return page('Non-conformités CIS' if failures_only else 'Rapport audit CIS90',filename,body)
def comparison(obj):
    body=section('Évolution des verdicts',table(['Verdict','Initial','Fusionné'],[[k,obj['before'][k],obj['after'][k]] for k in STATES])+bar(obj['before'])+bar(obj['after'])+'<p>'+e(obj['resolved'])+' UNKNOWN résolus ; '+e(obj['new_unknown'])+' nouveaux UNKNOWN.</p>')
    if obj['before_complete']!=obj['after_complete']:body+='<p class="warning">Périmètre modifié : effet de la fusion et de la complétude non isolé.</p>'
    body+=section('Matrice des transitions',matrix(obj['transitions']))+section('Transitions détaillées',table(['CIS','Avant','Après','Justification','Hypothèses'],[[x['cis_id'],x['before'],x['after'],x['reason'],x.get('assumptions')] for x in obj['controls']]))
    return page('Rapport de comparaison','Phase 1 → Phase 2 · Sans defaults',body)
def merge_report(obj):
    body=section('Résultat de fusion','<p>'+e(obj['status'])+' · '+e(len(obj['events']))+' événements · '+e(len(obj['conflicts']))+' conflits.</p>')
    for key,title in [('conflicts','Conflits et blocages'),('events','Provenance des lignes')]:
        if obj[key]:body+=section(title,table(['Action','Source','Ligne','Source existante','Ligne existante'],[[x.get(k) for k in ('action','source','line','existing_source','existing_line')] for x in obj[key]]))
    return page('Rapport de fusion','Même instantané déclaré',body)
def requirements_report(obj):
    return page('Informations manquantes',str(obj['unknown'])+' contrôles UNKNOWN',section('Demandes à l’administrateur','<p>'+e(obj['message'])+'</p>'+table(['CIS','Contrôle','Justification','Complément CFG','Autres preuves'],[[x['cis_id'],x['title'],x['reason'],x['cfg_request'],[y['question'] for y in x.get('other_evidence',[])]] for x in obj['controls']])))
def final_report(r):
    mode='SIMULATION NON RÉELLE' if r['simulation'] else 'Aucune preuve renseignée' if r.get('review_status')=='EMPTY' else 'REVUE DÉCLARATIVE NON AUTHENTIFIÉE'
    body=section('Résumé exécutif',metrics(r['after_counts'])+bar(r['after_counts'])+'<p class="warning">'+e(mode)+' · Les résultats documentaires ne modifient pas le CFG ni l’IR.</p>')
    body+=section('Périmètre et méthodologie',table(['Paramètre','Valeur'],[['Complétude initiale','Déclarée' if r['initial_complete'] else 'Partielle'],['Complétude fusionnée','Déclarée' if r['merged_complete'] else 'Partielle'],['Defaults','Non utilisés'],['Référentiel','CIS Cisco IOS 15 v4.1.1']])+('<p class="warning">Effet de la fusion et de la complétude non isolé.</p>' if r['initial_complete']!=r['merged_complete'] else ''))
    if r.get('technical_profile'):body+=section('Profil technique fusionné',table(['Champ','Valeur'],flat(r['technical_profile'])))
    body+=section('Évolution des trois phases',table(['Verdict','Initial','Fusionné','Documentaire'],[[k,r['initial_counts'][k],r['before_counts'][k],r['after_counts'][k]] for k in STATES])+''.join(bar(r[k]) for k in ('initial_counts','before_counts','after_counts'))+'<p>'+e(r['resolved'])+' UNKNOWN résolus en revue ; '+e(r['new_unknown'])+' nouveaux UNKNOWN.</p>')
    body+=section('Revue documentaire — transitions',matrix(r['transitions']))
    if r.get('review_status')!='EMPTY':body+=section('Provenance déclarée',table(['Champ','Valeur'],[['Réviseur',r['reviewer']],['Référence',r['evidence_reference']],*flat(r['declared_evidence'])]))
    fail=[x for x in r['controls'] if x['after']=='FAIL'];unk=[x for x in r['controls'] if x['after']=='UNKNOWN']
    if fail:body+=section('Non-conformités et remédiations',table(['CIS','Contrôle','Justification','Remédiation'],[[x['cis_id'],x['title'],x['reason'],x.get('remediation')] for x in fail]))
    if unk:body+=section('Informations manquantes',table(['CIS','Contrôle','Justification'],[[x['cis_id'],x['title'],x['reason']] for x in unk]))
    body+=section('Conclusion et limites','<p>'+e(len(fail))+' FAIL ; '+e(len(unk))+' UNKNOWN. Aucun taux de résolution ne constitue une certification.</p>'+''.join('<p>'+e(x)+'</p>' for x in r['limitations'])+'<p>Contrôles manuels exclus : '+e(r['manual_controls'])+'</p>')
    body+=section('Annexe — contrôles et provenance',table(['CIS','Contrôle','Initial','Fusionné','Final','Justification et preuves'],[[x['cis_id'],x['title'],x['initial'],x['before'],x['after'],[x['reason'],x['origin'],x['source'],x['documentary_evidence'],x['assumptions']]] for x in r['controls']]))
    body+=section('Traçabilité',table(['Empreinte','SHA-256'],[['CFG brut analysé (avant expurgation)',r['binding']['config_sha256']],['Audit',r['binding']['audit_sha256']]])+'<p>Le CFG exporté est expurgé ; son empreinte peut différer de celle du CFG brut.</p>')
    return page('Rapport final consolidé',r['hostname']+' · '+mode,body)


def static_final(initial,merged=None,comparison_data=None):
    current=merged or initial; audit=current['audit']; rows=audit['automated']; counts=audit['counts']; hostname=current['ir'].get('system',{}).get('identity',{}).get('hostname') or current['filename']
    body=section('Résumé exécutif',metrics(counts)+bar(counts)+'<p class="note">Audit statique uniquement. Revue documentaire non réalisée.</p>')
    body+=section('Périmètre et méthodologie','<p>'+e(audit.get('scope_warning'))+'</p>')
    if merged is not None and comparison_data is not None:
        body+=section('Audit initial et fusion',table(['Verdict','Initial','Fusionné'],[[k,initial['audit']['counts'][k],counts[k]] for k in STATES])+matrix(comparison_data['transitions']))
        if comparison_data['before_complete']!=comparison_data['after_complete']:body+='<p class="warning">Effet de la fusion et de la complétude non isolé.</p>'
    for status,title in [('FAIL','Non-conformités et remédiations'),('UNKNOWN','Informations manquantes')]:
        selected=[x for x in rows if x['status']==status]
        if selected:body+=section(title,table(['CIS','Contrôle','Justification','Remédiation'],[[x['cis_id'],x['title'],x['reason'],x.get('remediation') if status=='FAIL' else None] for x in selected]))
    body+=section('Annexe — contrôles exhaustifs',table(['CIS','Contrôle','Verdict','Justification','Preuves IR'],[[x['cis_id'],x['title'],x['status'],x['reason'],x.get('ir_paths')] for x in rows]))
    body+=section('Traçabilité','<p>CFG brut analysé (avant expurgation) : '+e(current['sha256'])+'</p><p>Contrôles manuels exclus : '+e(audit.get('manual',[]))+'</p>')
    return page('Rapport consolidé — audit statique',hostname,body)
