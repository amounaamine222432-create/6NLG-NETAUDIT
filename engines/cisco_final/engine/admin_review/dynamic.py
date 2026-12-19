"""Document contract bound to the exact CFG, canonical IR and conditional audit."""
import hashlib,json,html
from cisco_defaults.integration_contract import prepare_snapshot
from cisco_defaults.cli_review_v3 import digest as ir_digest
from .core import baseline,questionnaire_from_report,template,review
from .documentary import questions,apply_findings

def digest(value):
    return hashlib.sha256(json.dumps(value,sort_keys=True,ensure_ascii=False,allow_nan=False,separators=(',',':')).encode()).hexdigest()

def plan(ir,config_sha256,complete,defaults,native=None):
    canonical=prepare_snapshot(ir)
    report=baseline(canonical,complete,defaults) if native is None else native
    if report['snapshot_sha256']!=ir_digest(canonical) or report['completeness_declared']!=complete or report['ios15_defaults_assumed']!=defaults: raise ValueError('Audit incompatible')
    return plan_from_report(report,config_sha256,canonical.get('system',{}).get('identity',{}).get('hostname'))

def plan_from_report(report,config_sha256,hostname):
    if len(config_sha256)!=64 or any(c not in '0123456789abcdef' for c in config_sha256): raise ValueError('Empreinte CFG invalide')
    q=questionnaire_from_report(report)
    complete=q['complete'];defaults=q['defaults']
    unknown=[{k:x[k] for k in ('cis_id','title','conditional_reason','ir_paths')} for x in report['controls'] if x['conditional_status']=='UNKNOWN']
    if {x['cis_id'] for x in unknown}!={c for x in q['questions'] for c in x['controls']}: raise ValueError('Demandes incompatibles avec audit')
    q['questions'] += questions([x['cis_id'] for x in unknown])
    binding=dict(schema='6nlg.document.v2',config_sha256=config_sha256,audit_sha256=digest(report),complete=complete,defaults=defaults)
    return dict(**q,binding=binding,unknown_controls=unknown,hostname=hostname,baseline_counts=report['conditional_counts'])

def document(p):
    return dict(**template(p),binding=p['binding'],measurements={},reviewed_checks={})

def apply(ir,config_sha256,complete,defaults,doc,now=None):
    p=plan(ir,config_sha256,complete,defaults)
    if not isinstance(doc,dict) or doc.get('binding')!=p['binding']: raise ValueError('Document non lié à cette configuration et à cet audit')
    r=review(ir,{k:v for k,v in doc.items() if k not in ('binding','measurements','reviewed_checks')},complete,defaults,now=now)
    r=apply_findings(r,p,doc.get('measurements',{}),doc.get('reviewed_checks',{}),doc.get('reviewer'),doc.get('evidence_reference'),ir=prepare_snapshot(ir))
    r['binding']=p['binding'];r['strict_counts']=r['baseline_report']['counts'];r['remaining_requests']=[dict(x,controls=[c for c in x['controls'] if c in r['remaining_unknown']],exception_candidates=[c for c in x['exception_candidates'] if c in r['remaining_unknown']]) for x in p['questions'] if set(x['controls'])&set(r['remaining_unknown'])]
    return r

def requirements_html(p):
    e=lambda x:html.escape(str(x)); rows=''.join('<tr><td>'+e(x['id'])+'</td><td>'+e(x['kind'])+'</td><td>'+e(', '.join(x['controls']))+'</td><td>'+e(x['question'])+'</td></tr>' for x in p['questions'])
    return '<!doctype html><meta charset="utf-8"><title>6NLG — Informations manquantes</title><style>body{font:15px system-ui;margin:2em;color:#163c60}td,th{padding:10px;border:1px solid #ccc}table{border-collapse:collapse}</style><h1>Informations complémentaires — '+e(p['hostname'])+'</h1><p>UNKNOWN : '+e(p['unknown'])+' | Complétude : '+e(p['complete'])+' | Defaults : '+e(p['defaults'])+'</p><p>Empreinte audit : '+e(p['binding']['audit_sha256'])+'</p><p>Renseigner uniquement des faits vérifiés dans le modèle JSON associé. Les notes seules ne modifient aucun verdict. Mesures : objet measurements ; revue humaine : reviewed_checks. Chaque entrée exige coverage=true, reference, observation et value (mesure) ou criterion_satisfied et applicable=true (revue humaine). Aucun verdict libre. Ne transmettre aucun secret.</p><table><tr><th>Clé JSON</th><th>Type</th><th>CIS</th><th>Information demandée</th></tr>'+rows+'</table>'
