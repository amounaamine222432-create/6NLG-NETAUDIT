"""Two-phase workflow: existing engines, no vendor defaults, no verdict import."""
import csv
import hashlib
import html
import io
import json
from collections import Counter
from admin_review.core import baseline, questionnaire_from_report
from config_merger.engine import merge
from audit_cli import cell

STATUSES=('PASS','FAIL','UNKNOWN','NOT_APPLICABLE')
HINTS={'2.1.1.1.4':'ip ssh time-out','2.1.1.1.5':'ip ssh authentication-retries','2.1.1.2':'ip ssh version','2.1.2':'cdp run / no cdp run','2.2.1':'logging on / no logging on','1.2.9':'line vty ... / exec-timeout','1.2.10':'line vty ... / exec-timeout','2.3.1.1':'ntp authenticate / no ntp authenticate'}

def audit(ir, complete):
    return baseline(ir, complete, False)

def requests_for(report):
    q=questionnaire_from_report(report)
    rows=[]
    for r in report['controls']:
        if r['conditional_status']!='UNKNOWN': continue
        cid=r['cis_id']
        extra=[dict(kind=x['kind'],question=x['question']) for x in q['questions'] if cid in x['controls'] and x['kind']!='review']
        operational_only=cid in {'2.1.1.1.3','1.5.10'}
        rows.append(dict(cis_id=cid,title=r['title'],reason=r['conditional_reason'],ir_paths=r['ir_paths'],
            cfg_request=('Preuve opérationnelle nécessaire ; ne pas fabriquer de commande CFG.' if operational_only else 'Fournir les sections réellement configurées et leurs blocs parents : '+HINTS.get(cid,r['title'])),other_evidence=extra))
    return dict(unknown=len(rows),controls=rows,manual_controls=report['manual_controls'],message='Veuillez transmettre les extraits CFG/TXT réels du même équipement et du même instantané, avec leurs blocs parents. Ne pas inventer de valeurs ni de commandes de remédiation. Ne pas transmettre de secrets. Les preuves opérationnelles ou de périmètre sont à examiner séparément en phase 3 après fusion.')

def compare(before, after):
    b={r['cis_id']:r for r in before['controls']}; a={r['cis_id']:r for r in after['controls']}
    if len(a)!=87 or a.keys()!=b.keys(): raise ValueError('Périmètre CIS incompatible')
    rows=[dict(cis_id=cid,before=b[cid]['conditional_status'],after=r['conditional_status'],reason=r['conditional_reason'],source=r.get('conditional_source'),assumptions=r.get('assumptions',[])) for cid,r in a.items()]
    return dict(before=before['conditional_counts'],after=after['conditional_counts'],before_complete=before['completeness_declared'],after_complete=after['completeness_declared'],defaults=False,transitions=dict(Counter(x['before']+' -> '+x['after'] for x in rows)),resolved=sum(x['before']=='UNKNOWN' and x['after']!='UNKNOWN' for x in rows),new_unknown=sum(x['before']!='UNKNOWN' and x['after']=='UNKNOWN' for x in rows),controls=rows)

def safe_merge(initial, supplementary):
    result=merge(initial,[supplementary]); cfg=result['merged']
    # Export line provenance, not credential-derived command hashes or arbitrary block names.
    def safe_event(e):
        return {k:v for k,v in e.items() if k in ('action','source','line','existing_source','existing_line')}
    report=dict(status='MERGED' if cfg is not None else 'BLOCKED',same_snapshot_declared=True,events=[safe_event(e) for e in result['events']],conflicts=[safe_event(e) for e in result['conflicts']])
    return cfg,report

def html_report(title,obj):
    return '<!doctype html><html lang="fr"><meta charset="utf-8"><title>'+html.escape(title)+'</title><style>body{font:15px system-ui;margin:2rem;color:#163c60}pre{white-space:pre-wrap;overflow-wrap:anywhere}</style><h1>'+html.escape(title)+'</h1><pre>'+html.escape(json.dumps(obj,ensure_ascii=False,indent=2))+'</pre></html>'

def csv_report(rows,fields):
    buf=io.StringIO(); w=csv.DictWriter(buf,fieldnames=fields);w.writeheader();w.writerows({k:cell(r.get(k)) for k in fields} for r in rows);return '\ufeff'+buf.getvalue()
