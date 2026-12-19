"""Downloadable escaped reports for the same immutable static audit snapshot."""
from io import BytesIO
from html import escape
from collections import Counter
import json,zipfile

LABELS={'parsing_json':'Parsing V3 — JSON','ir_json':'Normalisation V5 — JSON','audit_json':'Audit Final V3 — JSON','parsing_html':'Parsing détaillé — HTML','ir_html':'Normalisation détaillée — HTML','audit_html':'Audit détaillé — HTML','final_html':'Rapport consolidé — HTML','final_pdf':'Rapport consolidé — PDF','bundle_zip':'Tous les résultats — ZIP'}

def js(x):return json.dumps(x,ensure_ascii=False,indent=2)
def e(x):return escape(str(x) if x is not None else '—')
def td(x):return e(x if not isinstance(x,(dict,list)) else js(x))
def table(headers,rows):
    return '<table><thead><tr>'+''.join('<th>'+e(h)+'</th>' for h in headers)+'</tr></thead><tbody>'+''.join('<tr>'+''.join('<td>'+td(x)+'</td>' for x in row)+'</tr>' for row in rows)+'</tbody></table>'
def evidence(row):
    data=row.get('evidence',[])
    if not isinstance(data,list):return js(data)
    return '\n'.join(str(x.get('source','?'))+':'+str(x.get('line','?'))+' — '+str(x.get('name',''))+' '+' '.join(map(str,x.get('args',[]))) if isinstance(x,dict) else str(x) for x in data)
def heading(r):
    m=r['meta'];return '<p><b>'+e(m['vendor'].upper())+'</b> · '+e(m['filename'])+' · Final V3</p><p>Portée déclarée : '+e(m['scope_declared'])+' · Profil : '+e(m['profile'])+' · Contexte statique exploitable : '+e(m['context_usable_for_static_audit'])+'</p><p class="notice">'+e(m['note'])+' Validation native et runtime non exécutées pour cet import. Conformité CIS intégrale non évaluée.</p>'
def parsing(r):
    p=r['parsing']['ir_v3'];return '<h2>Phase 1 — Parsing hybride V3</h2>'+table(['Indicateur','Valeur'],r['stages']['parsing'].items())+'<h3>Fichiers</h3>'+table(['Chemin','Octets','SHA-256'],[[x['path'],x['bytes'],x['sha256']] for x in r['files']])+'<h3>Includes et diagnostics</h3><pre>'+e(js({'includes':p['includes'],'issues':p['issues']}))+'</pre><h3>Directives dans leur ordre réel</h3>'+table(['Source','Ligne','Contexte','Directive','Arguments'],[[d['source'],d['line'],' / '.join(d['context']),d['name'],' '.join(map(str,d['args']))] for d in p['directives']])
def norm(r):
    ir=r['ir'];body='<h2>Phase 2 — Normalisation IR V5</h2>'+table(['Indicateur','Valeur'],r['stages']['normalization'].items())+'<h3>Groupes sémantiques</h3>'+table(['Groupe','Nombre'],[[k,len(v)] for k,v in ir['groups'].items()])
    for k,rows in ir['groups'].items():
        if rows:body+='<details><summary>'+e(k)+' ('+str(len(rows))+')</summary>'+table(['Source','Ligne','Directive','Arguments','Contexte'],[[d['source'],d['line'],d['name'],' '.join(map(str,d['args'])),' / '.join(d['context'])] for d in rows])+'</details>'
    return body+'<h3>Diagnostics effectifs (compatibilité V3)</h3><pre>'+e(js(r['classification_diagnostics_effective']))+'</pre>'
def audit(r):
    rows=r['audit']['results'];return '<h2>Phase 3 — Audit Final V3</h2>'+table(['Verdict','Nombre'],r['audit']['counts'].items())+'<p>Le score PASS/FAIL n’est ni une précision statistique ni une certification.</p>'+table(['Contrôle / référence','Verdict','Justification','Preuves / observations','Vérification complémentaire'],[[x['id']+' — '+x['title']+'\n'+str(x.get('reference',''))+((' p. '+str(x['page'])) if x.get('page') is not None else ''),x['status'],x['reason'],evidence(x)+(('\nObservations locales : '+js(x['partial_observations'])) if x.get('partial_observations') else ''),x.get('verification_remaining','')] for x in rows])+'<h3>Politique appliquée</h3><pre>'+e(js(r['policy']))+'</pre>'
def html_report(r,kind):
    parts={'parsing_html':parsing,'ir_html':norm,'audit_html':audit}
    body=heading(r)+(''.join(fn(r) for fn in (parsing,norm,audit)) if kind=='final_html' else parts[kind](r))
    return ('<!doctype html><html lang="fr"><head><meta charset="utf-8"><title>6NLG NetAudit — Proxy</title><style>body{margin:32px;font:14px system-ui;color:#19304b}h1{color:#126e78;border-bottom:3px solid #32a6aa;padding-bottom:12px}h2{background:#e7f3f4;padding:13px}table{border-collapse:collapse;width:100%;margin:14px 0;font-size:12px}th,td{border:1px solid #dce6ee;padding:8px;text-align:left;vertical-align:top;white-space:pre-wrap;overflow-wrap:anywhere}th{background:#183a55;color:white}tr:nth-child(even){background:#f2f7fa}pre{white-space:pre-wrap;overflow-wrap:anywhere}summary{font-weight:bold;padding:8px;cursor:pointer}.notice{background:#fff5db;border-left:4px solid #c79a35;padding:12px}@media print{body{margin:0;font-size:10pt}tr{break-inside:avoid}thead{display:table-header-group}details{display:block}}</style></head><body><h1>NetAudit · 6NLG / SUP’COM</h1>'+body+'</body></html>').encode('utf-8')

def pdf_report(r):
    from reportlab.platypus import SimpleDocTemplate,Paragraph,Spacer,Table,TableStyle,LongTable
    from reportlab.lib import colors
    from reportlab.lib.styles import getSampleStyleSheet,ParagraphStyle
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.enums import TA_LEFT
    from reportlab.lib.units import mm
    buf=BytesIO();styles=getSampleStyleSheet();styles.add(ParagraphStyle(name='SmallAudit',fontName='Helvetica',fontSize=8,leading=11,spaceAfter=2,splitLongWords=True));styles.add(ParagraphStyle(name='CellHead',parent=styles['SmallAudit'],fontName='Helvetica-Bold',textColor=colors.white))
    def p(x,style='SmallAudit'):
        # Paragraph XML is escaped. Limit single cells; complete proofs in JSON/HTML.
        s=str(x or '—');s=s[:1800]+(' [voir JSON]' if len(s)>1800 else '')
        s=''.join(c if ord(c)>=32 or c in '\n\t' else ' ' for c in s)
        return Paragraph(escape(s).replace('\n','<br/>'),styles[style])
    def t(headers,rows,widths):
        data=[[p(x,'CellHead') for x in headers]]+[[p(x) for x in row] for row in rows]
        obj=LongTable(data,colWidths=widths,repeatRows=1,hAlign='LEFT');obj.setStyle(TableStyle([('BACKGROUND',(0,0),(-1,0),colors.HexColor('#193B54')),('ROWBACKGROUNDS',(0,1),(-1,-1),[colors.white,colors.HexColor('#F0F6F8')]),('VALIGN',(0,0),(-1,-1),'TOP'),('GRID',(0,0),(-1,-1),0.35,colors.HexColor('#D7E4E9')),('TOPPADDING',(0,0),(-1,-1),6),('BOTTOMPADDING',(0,0),(-1,-1),6)]));return obj
    m=r['meta'];w=174*mm;story=[p('NETAUDIT / 6NLG','Title'),p('Rapport consolidé - '+m['vendor'].upper(),'Heading1'),p(m['filename']),p('Portée déclarée : '+m['scope_declared']+' / profil : '+m['profile']),p(m['note']),p('Validation native / runtime : non exécutée sur cet import. Conformité CIS intégrale : non évaluée.'),Spacer(1,8)]
    for key,title in [('parsing','1. Parsing V3'),('normalization','2. Normalisation V5'),('audit','3. Audit Final V3')]:
        story.extend([p(title,'Heading2'),t(['Indicateur','Valeur'],list(r['stages'][key].items()),[105*mm,69*mm]),Spacer(1,8)])
    story.extend([p('Verdicts statiques','Heading2'),t(['Verdict','Nombre'],list(r['audit']['counts'].items()),[105*mm,69*mm]),Spacer(1,8),p('Résultats détaillés','Heading2')])
    for x in r['audit']['results']:
        # One short block per rule; avoid page-spanning oversized table cells.
        story.extend([p(x['id']+' - '+x['title'],'Heading3'),p(x['status']+' | '+x['reason']),p('Référence : '+str(x.get('reference',''))+(' / p. '+str(x.get('page')) if x.get('page') else '')),p('Preuves : '+(evidence(x)[:850] or 'Non disponibles') ),p('Vérification restante : '+str(x.get('verification_remaining',''))),Spacer(1,6)])
    story.extend([p('Traçabilité','Heading2'),p('SHA-256 de l’import : '+m['upload_sha256']),p('Les rapports JSON et HTML contiennent les directives et les preuves détaillées. Le présent PDF est une synthèse statique.')])
    def footer(canvas,doc):
        canvas.setStrokeColor(colors.HexColor('#D9E4E9'));canvas.line(18*mm,15*mm,192*mm,15*mm);canvas.setFont('Helvetica',8);canvas.setFillColor(colors.HexColor('#627C88'));canvas.drawString(18*mm,10*mm,'6NLG / NetAudit - Audit statique');canvas.drawRightString(192*mm,10*mm,str(doc.page))
    SimpleDocTemplate(buf,pagesize=A4,rightMargin=18*mm,leftMargin=18*mm,topMargin=17*mm,bottomMargin=20*mm,title='NetAudit 6NLG - '+m['vendor']).build(story,onFirstPage=footer,onLaterPages=footer)
    return buf.getvalue()

def file_for(r,kind):
    if kind in ('parsing_json','ir_json','audit_json'):
        payload={'parsing_json':r['parsing'],'ir_json':r['ir'],'audit_json':{'meta':r['meta'],'audit':r['audit'],'policy':r['policy']}}[kind]
        return js(payload).encode('utf-8'),kind+'.json','application/json'
    if kind.endswith('_html') and kind in LABELS:return html_report(r,kind),kind+'.html','text/html'
    if kind=='final_pdf':return pdf_report(r),'rapport_final.pdf','application/pdf'
    if kind=='bundle_zip':
        buf=BytesIO()
        with zipfile.ZipFile(buf,'w',zipfile.ZIP_DEFLATED) as z:
            for k in LABELS:
                if k=='bundle_zip':continue
                if k=='final_pdf':
                    try:data,name,_=file_for(r,k)
                    except ImportError:continue
                else:data,name,_=file_for(r,k)
                z.writestr(name,data)
            z.writestr('manifest.json',js({'meta':r['meta'],'files':r['files'],'stages':r['stages']}))
        return buf.getvalue(),'resultats_proxy.zip','application/zip'
    raise KeyError(kind)
