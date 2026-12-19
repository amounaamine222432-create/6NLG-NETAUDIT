"""Five standalone, escaped HTML reports; no changes to evaluation."""
from collections import Counter
from .adaptive_reports import e, table, section, page, metrics, bar, matrix, flat, observed, STATES

KINDS=('configurations_html','parsing_html','ir_html','audit_html','final_static_html')
LABELS={'initial':'Configuration initiale','supplementary':'Configuration supplémentaire','merged':'Configuration fusionnée'}
NAMES={'identity':'Identité','management':'Administration et accès','ip_services':'Services IP','logging':'Journalisation','security':'Sécurité et ACL','interfaces':'Interfaces','aaa':'AAA','snmp':'SNMP','ntp':'NTP'}

def fold(title,body):
    return '<details open><summary>'+e(title)+'</summary>'+body+'</details>'

def filtered(headers,rows,status=False):
    options='<label>Verdict <select data-status><option value="">Tous</option>'+''.join('<option>'+s+'</option>' for s in STATES)+'</select></label> <label>Chapitre <select data-family><option value="">Tous</option><option value="1">Administration</option><option value="2">Services</option><option value="3">Réseau</option></select></label>' if status else ''
    return '<div class="filterable"><div class="tools"><label>Rechercher <input data-query type="search" placeholder="Mot-clé ou identifiant"></label> '+options+' <span data-count></span></div>'+table(headers,rows)+'</div>'

SCRIPT='''<script>document.querySelectorAll('.filterable').forEach(box=>{const q=box.querySelector('[data-query]'),s=box.querySelector('[data-status]'),f=box.querySelector('[data-family]'),rows=[...box.querySelectorAll('tbody tr')];function apply(){let n=0;for(const r of rows){const ok=r.textContent.toLowerCase().includes(q.value.toLowerCase())&&(!s||!s.value||r.cells[2].textContent===s.value)&&(!f||!f.value||r.cells[0].textContent.startsWith(f.value+'.'));r.hidden=!ok;if(ok)n++;}box.querySelector('[data-count]').textContent=n+' / '+rows.length;}box.querySelectorAll('input,select').forEach(x=>x.addEventListener('input',apply));apply();});</script>'''
STYLE='''<style>.tools{display:flex;gap:12px;flex-wrap:wrap;align-items:center;margin:12px 0}.tools input,.tools select{padding:8px;border:1px solid #b9cdd8;border-radius:6px}nav{padding:14px 0}nav a{margin-right:16px;color:#126e70}details{overflow:auto}pre{background:#102b40;color:#e0f0f5;padding:15px;border-radius:8px}section{overflow:auto}@media print{.tools,nav{display:none}tr[hidden]{display:table-row!important}}</style>'''

def audit_body(p):
    a=p['audit']; rows=a['automated']; req={r['cis_id']:r for r in p.get('requests',{}).get('controls',[])}
    data=[]
    for x in rows:
        r=req.get(x['cis_id'],{}); action=x.get('remediation') if x['status']=='FAIL' else ([r.get('cfg_request'),*[y.get('question') for y in r.get('other_evidence',[])] ] if x['status']=='UNKNOWN' else None)
        if isinstance(action,str):action=action.replace('<em>','').replace('</em>','')
        data.append([x['cis_id'],x['title'],x['status'],x.get('strict_status'),x['reason'],x.get('ir_paths'),action,[x.get('evidence_origin'),*(x.get('assumptions') or []),x.get('conditional_source')]])
    return metrics(a['counts'])+bar(a['counts'])+'<p class="warning">'+e(a.get('scope_warning'))+' · Aucun défaut constructeur supposé.</p>'+filtered(['CIS','Contrôle','Verdict','Strict','Justification','Preuves IR','Action / preuve attendue','Origine et hypothèses'],data,True)+'<p>Contrôles manuels exclus : '+e(a.get('manual',[]))+'</p>'

def render(kind,snapshots,fusion=None):
    assert kind in KINDS
    current=snapshots.get('merged') or snapshots['initial']; host=current['ir'].get('system',{}).get('identity',{}).get('hostname') or current['filename']
    titles=dict(zip(KINDS,['01 — Configurations','02 — Parsing TTP','03 — Normalisation IR','04 — Audit CIS90','05 — Rapport final consolidé']))
    body=''
    if kind==KINDS[-1]:
        a=current['audit']; body+=section('Synthèse finale',metrics(a['counts'])+bar(a['counts'])+'<p>'+e(a.get('scope_warning'))+'</p>')
        if fusion:
            m=fusion['merge']; body+=section('Fusion', '<p>'+e(m['status'])+' · '+e(len(m['events']))+' événements · '+e(len(m['conflicts']))+' conflits.</p>'+fold('Provenance et conflits',table(['Type','Action','Source','Ligne','Source existante','Ligne existante'],[[k,x.get('action'),x.get('source'),x.get('line'),x.get('existing_source'),x.get('existing_line')] for k in ('events','conflicts') for x in m[k]])))
            c=fusion.get('comparison');
            if c:body+=section('Évolution initiale / fusionnée',table(['Verdict','Initial','Fusionné'],[[k,c['before'][k],c['after'][k]] for k in STATES])+matrix(c['transitions'])+'<p>'+e(c['resolved'])+' UNKNOWN résolus ; '+e(c['new_unknown'])+' nouveaux UNKNOWN.</p>'+('<p class="warning">Effet de la fusion et de la complétude non isolé.</p>' if c['before_complete']!=c['after_complete'] else '')+fold('Transitions détaillées',filtered(['CIS','Avant','Après','Justification'],[[x['cis_id'],x['before'],x['after'],x['reason']] for x in c['controls'] if x['before']!=x['after']])))
            else:body+='<p class="warning">Fusion bloquée : seul l’audit initial est disponible.</p>'
        else:body+='<p>Audit initial uniquement ; aucun complément importé.</p>'
        for status,title in [('FAIL','Non-conformités'),('UNKNOWN','Informations manquantes')]:
            rows=[x for x in a['automated'] if x['status']==status]; req={x['cis_id']:x for x in current.get('requests',{}).get('controls',[])}
            if rows:body+=section(title,filtered(['CIS','Contrôle','Justification','Action / preuve attendue'],[[x['cis_id'],x['title'],x['reason'],(x.get('remediation') or '').replace('<em>','').replace('</em>','') if status=='FAIL' else [req.get(x['cis_id'],{}).get('cfg_request'),*[y.get('question') for y in req.get(x['cis_id'],{}).get('other_evidence',[])]]] for x in rows]))
        body+=section('Traçabilité',table(['Configuration','SHA-256 du CFG avant expurgation'],[[LABELS[k],p['sha256']] for k,p in snapshots.items()])+'<p>Contrôles manuels exclus : '+e(a.get('manual',[]))+' · UNKNOWN maintenus sans preuve suffisante.</p>')
    else:
        body+='<nav>'+''.join('<a href="#'+k+'">'+e(LABELS[k])+'</a>' for k in snapshots)+'</nav>'
        for k,p in snapshots.items():
            content='<p>'+e(p['filename'])+'</p>'
            if kind==KINDS[0]:content+='<p>Source expurgée des secrets.</p>'+filtered(['Ligne','Commande'],list(enumerate(p['source'].splitlines(),1)))
            elif kind==KINDS[1]:
                d=p['parsing']; records=d.get('records',[]); counts=Counter(x.get('family','Autre') for x in records);content+=table(['Indicateur','Valeur'],[['Enregistrements',d.get('record_count')],['Non reconnues',d.get('unmatched_count')],['Ambiguïtés',len(d.get('ambiguous_lines',[]))]])+table(['Famille','Enregistrements'],counts.items())
                for family in counts:content+=fold(family,filtered(['Ligne','Règle TTP','Valeurs','Contexte'],[[x.get('line'),x.get('rule'),x.get('values'),x.get('context_lines')] for x in records if x.get('family','Autre')==family]))
                for key,title in [('unmatched_lines','Non reconnues'),('ambiguous_lines','Ambiguïtés')]:
                    if d.get(key):content+=fold(title,table(['Détail'],[[x] for x in d[key]]))
            elif kind==KINDS[2]:
                ir=p['ir'];groups=[*ir.get('system',{}).items(),*ir.get('routing',{}).items(),*((n,v) for n,v in ir.items() if n not in ('system','routing','contract_version'))]; content+='<p>Champs non observés masqués ; valeurs explicites conservées.</p>'
                for n,v in groups:
                    if observed(v):content+=fold(NAMES.get(n,n.replace('_',' ').capitalize()),filtered(['Champ IR','Valeur observée'],flat(v)))
            elif kind==KINDS[3]:content+=audit_body(p) if 'audit' in p else '<p>Complément seul : aucun audit indépendant.</p>'
            body+='<div id="'+k+'">'+section(LABELS[k],content)+'</div>'
    return page(titles[kind],str(host)+' · Cisco IOS · CIS90',body).replace('</head>',STYLE+'</head>').replace('</body>',SCRIPT+'</body>').replace('Analyse statique et documentaire','Analyse statique')
