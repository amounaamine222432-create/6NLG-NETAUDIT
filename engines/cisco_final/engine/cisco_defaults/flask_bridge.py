"""Phase 5.9: framework-neutral bridge for the existing Flask audit route."""
from copy import deepcopy
from collections import Counter
from html import escape
from .integration_contract import prepare_snapshot, VERDICTS
from .verdict_guard import evaluate_guarded_candidates
from .effective_resolver import EffectiveValuesResolver
from .registry import Registry


def attach_comparison(payload, ir, *, partial_config, operational_evidence=None):
    """Return a new payload; preserve the actual official audit, including its downloads.

    Call with the original full IR and the exact options used by the audit route.
    Never pass a compact export or browser-supplied attestations.
    """
    if type(partial_config) is not bool:
        raise ValueError('partial_config must be boolean')
    snapshot = prepare_snapshot(ir)
    official = payload['audit']['automated']
    ids = set(Registry().ids())
    if len(official) != 87 or {r['cis_id'] for r in official} != ids or any(r['status'] not in VERDICTS for r in official):
        raise ValueError('Invalid official audit coverage')
    opts = dict(partial_config=partial_config, operational_evidence=deepcopy(operational_evidence))
    guarded = evaluate_guarded_candidates(snapshot, **opts)
    observed = EffectiveValuesResolver().resolve(snapshot, **opts)
    baseline = {r['cis_id']:r['status'] for r in official}
    rows = []
    for r in guarded['controls']:
        cid = r['cis_id']
        if r['baseline_verdict'] != baseline[cid] or r['retained_verdict'] != baseline[cid]:
            raise ValueError('Official and recomputed baseline differ; check audit options')
        obs = observed['controls'][cid]['observations']
        rows.append(dict(cis_id=cid, family=r['family'], baseline_verdict=baseline[cid], candidate_verdict=r['candidate_verdict'], candidate_verdict_before_guard=r['candidate_verdict_before_guard'], applicability=r['applicability'], reason_code=r['reason_code'], guard_blockers=r['guard_blockers'], observation_statuses=sorted({o['status'] for o in obs})))
    if len(rows)!=87 or {r['cis_id'] for r in rows}!=ids:
        raise ValueError('Invalid candidate coverage')
    report = dict(mode='CANDIDATE_ONLY', automatic_application=False, verdict_changes_authorized=False, controls=rows, summary=dict(baseline={v:sum(r['baseline_verdict']==v for r in rows) for v in sorted(VERDICTS)}, candidate={v:sum(r['candidate_verdict']==v for r in rows) for v in sorted(VERDICTS)}, changed=sum(r['baseline_verdict']!=r['candidate_verdict'] for r in rows), transitions=dict(Counter(r['baseline_verdict']+'->'+r['candidate_verdict'] for r in rows))))
    result=deepcopy(payload)
    result['candidate_comparison']=report
    return result


def comparison_html(report):
    """Escaped standalone fragment for inclusion in the existing audit tab."""
    if report.get('mode')!='CANDIDATE_ONLY' or report.get('verdict_changes_authorized') is not False:
        raise ValueError('Unsafe report mode')
    def e(value): return escape(str(value), quote=True)
    cols=('cis_id','family','baseline_verdict','candidate_verdict','applicability','reason_code','guard_blockers','observation_statuses')
    head=''.join('<th>'+e(x)+'</th>' for x in ('CIS','Famille','Officiel','Candidat','Applicabilité','Justification','Blocages','Observations'))
    body=''.join('<tr>'+''.join('<td>'+e(', '.join(r[k]) if isinstance(r[k],list) else r[k])+'</td>' for k in cols)+'</tr>' for r in report['controls'])
    return '<section id="candidateComparison"><h2>Comparaison CIS — mode candidat</h2><p>Les verdicts officiels restent inchangés.</p><p>Contrôles différents : '+e(report['summary']['changed'])+'</p><div style="overflow-x:auto"><table><thead><tr>'+head+'</tr></thead><tbody>'+body+'</tbody></table></div></section>'
