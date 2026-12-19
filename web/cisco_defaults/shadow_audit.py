"""Read-only parallel audit. No proposed verdict is authoritative or calculated here."""
from collections import Counter
from copy import deepcopy
import hashlib
import json
from .integration_contract import prepare_snapshot, validate_outputs, InterfaceContractError
from .effective_resolver import EffectiveValuesResolver
from audit_engine.cis90_all import evaluate_cis90


def run_shadow_audit(ir, *, partial_config=True, operational_evidence=None):
    if type(partial_config) is not bool:
        raise InterfaceContractError('partial_config must be boolean')
    snapshot = prepare_snapshot(ir)
    digest = hashlib.sha256(json.dumps(snapshot, sort_keys=True, ensure_ascii=False, allow_nan=False).encode()).hexdigest()
    baseline = evaluate_cis90(deepcopy(snapshot), partial_config=partial_config, operational_evidence=deepcopy(operational_evidence))
    report = EffectiveValuesResolver().resolve(deepcopy(snapshot), partial_config=partial_config, operational_evidence=deepcopy(operational_evidence))
    validate_outputs(baseline, report)
    rows = []
    for row in baseline['automated']:
        cid, verdict = row['cis_id'], row['status']
        resolved = report['controls'][cid]
        applicability = resolved['applicability']['status']
        statuses = sorted({o['status'] for o in resolved['observations']})
        flags = []
        if applicability == 'CONFLICT' or 'CONFLICT' in statuses:
            flags.append('EVIDENCE_CONFLICT')
        if verdict == 'NOT_APPLICABLE' and applicability != 'NOT_APPLICABLE':
            flags.append('REVIEW_BASELINE_NA')
        if applicability == 'NOT_APPLICABLE' and verdict != 'NOT_APPLICABLE':
            flags.append('REVIEW_APPLICABILITY')
        if 'DEFAULT_BLOCKED' in statuses:
            flags.append('DEFAULT_NOT_AUTHORIZED')
        if 'DEFERRED_SCOPE' in statuses:
            flags.append('SCOPE_REQUIRED')
        rows.append({'cis_id':cid,'baseline_verdict':verdict,'retained_verdict':verdict,'candidate_verdict':None,'applicability':applicability,'observation_statuses':statuses,'review_flags':flags})
    return {'mode':'SHADOW_OBSERVATION_ONLY','snapshot_sha256':digest,'partial_config':partial_config,'automatic_application':False,'verdict_changes_authorized':False,'controls':rows,'manual_control_ids':[r['cis_id'] for r in baseline['manual']], 'summary':{'controls':len(rows),'baseline_verdicts':dict(Counter(r['baseline_verdict'] for r in rows)),'applicability':dict(Counter(r['applicability'] for r in rows)),'review_flags':dict(Counter(f for r in rows for f in r['review_flags'])),'retained_verdict_changes':0,'candidate_verdicts_evaluated':0}}
