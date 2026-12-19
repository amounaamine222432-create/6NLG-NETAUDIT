"""Phase 5.4.1: AAA candidate verdicts, independent of production audit.
No default activation. Existing explicit-rule evaluations remain provisional.
"""
from collections import Counter
from copy import deepcopy
from audit_engine.cis90_all import evaluate_cis90
from .integration_contract import prepare_snapshot, validate_outputs
from .effective_resolver import EffectiveValuesResolver
from .inheritance_resolver import observe_inheritance
from .context import build_context

IDS = tuple(f'1.1.{i}' for i in range(1,12))

def evaluate_aaa_candidates(ir, *, partial_config=True, operational_evidence=None,
                            verified_scope=None, approved_exceptions=()):
    if type(partial_config) is not bool:
        raise ValueError('partial_config must be bool')
    doc = prepare_snapshot(ir)
    baseline = evaluate_cis90(deepcopy(doc), partial_config=partial_config,
                              operational_evidence=deepcopy(operational_evidence))
    report = EffectiveValuesResolver().resolve(doc, partial_config=partial_config,
        operational_evidence=operational_evidence, verified_scope=verified_scope,
        approved_exceptions=approved_exceptions)
    validate_outputs(baseline, report)
    ctx = build_context(doc, partial_config=partial_config, operational_evidence=operational_evidence)
    aaa = doc['system']['aaa']; enabled = aaa.get('enabled')
    rows = []
    for old in baseline['automated']:
        cid = old['cis_id']
        if cid not in IDS: continue
        app = report['controls'][cid]['applicability']['status']
        candidate = old['status']; reason = 'BASELINE_RULE_REUSED'
        if app == 'CONFLICT':
            candidate, reason = 'UNKNOWN', 'APPLICABILITY_CONFLICT'
        elif app == 'NOT_APPLICABLE':
            candidate, reason = 'NOT_APPLICABLE', 'REVIEWED_SCOPE_EXCEPTION'
        elif cid == '1.1.5' and app != 'APPLICABLE':
            candidate, reason = 'UNKNOWN', 'TTY_SCOPE_UNVERIFIED'
        elif enabled is None:
            candidate, reason = 'UNKNOWN', 'AAA_ACTIVATION_UNVERIFIED'
        elif enabled is False:
            candidate, reason = 'FAIL', 'AAA_EXPLICITLY_DISABLED'
        elif cid == '1.1.1':
            obs = report['controls'][cid]['observations'][0]
            candidate = 'PASS' if obs['status']=='IR_VALUE_OBSERVED' and obs['effective_value'] is True else 'UNKNOWN'
            reason = 'AAA_BOOLEAN_OBSERVATION'
        elif cid in ('1.1.4','1.1.5','1.1.6'):
            prefixes = {'1.1.4':('con ','console'), '1.1.5':('tty',), '1.1.6':('vty',)}[cid]
            lines = [x for x in doc['system']['management'].get('lines') or [] if x['name'].lower().startswith(prefixes)]
            # Do not transform an explicit non-AAA line into inherited AAA.
            if any((x.get('authentication') or {}).get('method') not in (None,'aaa') for x in lines):
                candidate, reason = 'FAIL', 'EXPLICIT_NON_AAA_LINE'
            elif any(not (x.get('authentication') or {}).get('method_list') for x in lines):
                observations = [observe_inheritance(doc,ctx,protocol='aaa',scope={'line':x['name']},parameter='method_list') for x in lines]
                if any(o.status=='UNKNOWN' for o in observations):
                    candidate, reason = 'UNKNOWN', 'LINE_INHERITANCE_UNVERIFIED'
        rows.append({'cis_id':cid,'baseline_verdict':old['status'],'retained_verdict':old['status'],
                     'candidate_verdict':candidate,'reason_code':reason,'applicability':app})
    assert set(x['cis_id'] for x in rows)==set(IDS) and len(rows)==11
    return {'mode':'AAA_CANDIDATE_ONLY','automatic_application':False,'verdict_changes_authorized':False,
            'controls':rows,'summary':{'candidate_verdicts':dict(Counter(x['candidate_verdict'] for x in rows)),
            'candidate_changes':sum(x['baseline_verdict']!=x['candidate_verdict'] for x in rows)}}
