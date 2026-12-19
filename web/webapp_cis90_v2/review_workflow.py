"""Phase 3: bound documentary review, separate from static audit."""
from collections import Counter
from admin_review.dynamic import plan, document, apply
from review_remaining import synthetic

def requirements(package):
    return plan(package['ir'],package['sha256'],package['native']['completeness_declared'],False)

def consolidate(initial, merged, doc=None, simulation=False):
    p=requirements(merged)
    if simulation:
        if doc is not None: raise ValueError('Simulation et document exclusifs')
        doc=synthetic(p)
    elif not isinstance(doc,dict) or doc.get('reviewer')=='LAB SYNTHETIQUE' or doc.get('evidence_reference')=='SIMULATION NON REELLE':
        raise ValueError('Document réel requis, simulation interdite en mode déclaratif')
    r=apply(merged['ir'],merged['sha256'],p['complete'],False,doc)
    b={x['cis_id']:x for x in initial['audit']['automated']}
    m={x['cis_id']:x for x in merged['audit']['automated']}
    rows=[]
    for x in r['controls']:
        cid=x['cis_id']; old=m[cid]
        if x['before']!=old['status']: raise ValueError('Audit statique incompatible')
        # Phase 3 is restricted to unresolved controls; conflicting evidence must be examined separately.
        if x['before']!='UNKNOWN' and x['before']!=x['after']: raise ValueError('La preuve contredit un verdict déterminé : revue séparée nécessaire')
        rows.append(dict(cis_id=cid,title=x['title'],initial=b[cid]['status'],before=x['before'],after=x['after'],origin=x['origin'],reason=x['reason'],source=x['source'],assumptions=x['assumptions'],documentary_evidence=x.get('documentary_evidence',[]),remediation=old.get('remediation','') if x['after']=='FAIL' else ''))
    if len(rows)!=87 or len({x['cis_id'] for x in rows})!=87: raise ValueError('Couverture CIS invalide')
    return dict(simulation=simulation,attestation_authenticated=False,hostname=p['hostname'],binding=p['binding'],reviewer=r['reviewer'],evidence_reference=r['evidence_reference'],initial_complete=initial['native']['completeness_declared'],merged_complete=p['complete'],defaults=False,declared_evidence={k:r[k] for k in ('scope','inventory','approved_exceptions','output_sha256','notes_sha256','collected_at')},initial_counts=initial['audit']['counts'],before_counts=r['before_counts'],after_counts=r['after_counts'],resolved=r['resolved'],new_unknown=r['new_unknown'],transitions=dict(Counter(x['before']+' -> '+x['after'] for x in rows)),controls=rows,remaining_unknown=r['remaining_unknown'],remaining_requests=r['remaining_requests'],manual_controls=r['manual_controls'],limitations=r['limitations']+['Les preuves et leur authenticité ne sont pas vérifiées automatiquement.','Simulation fictive : aucun résultat réel.' if simulation else 'Revue déclarative : aucune certification.','Complétude initiale et finale potentiellement différentes.'])
