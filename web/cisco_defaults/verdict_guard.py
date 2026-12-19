"""5.5–5.8: conservative review of candidates, not production verdicts."""
from collections import Counter
from copy import deepcopy
from .family_candidates import evaluate_all_candidates, UNIVERSAL
from .integration_contract import prepare_snapshot, VERDICTS
from .registry import Registry
from .effective_resolver import EffectiveValuesResolver

# These predicates are not yet independently validated in full.
PARTIAL_PROOF = {'ACL_REFERENCE_RESOLVED_ONLY', 'BASELINE_RULE_REUSED', 'LEGACY_PARTIAL_PREDICATE_REUSED'}

def evaluate_guarded_candidates(ir, **kwargs):
    doc = prepare_snapshot(ir)
    opts = deepcopy(kwargs)
    # Materialize iterables so all consumers see identical attestations.
    for k in ('approved_exceptions','verified_inventory'):
        if k in opts: opts[k] = tuple(opts[k])
    original = evaluate_all_candidates(doc, **opts)
    evidence = EffectiveValuesResolver().resolve(doc, **{k:v for k,v in opts.items() if k in ('partial_config','operational_evidence','verified_scope','approved_exceptions','outputs','collected_at','now')})
    rows = original['controls']; expected = set(Registry().ids())
    if len(rows)!=87 or {r['cis_id'] for r in rows}!=expected: raise ValueError('Candidate coverage mismatch')
    covered = set(opts.get('verified_inventory',()))
    approved = set(opts.get('approved_exceptions',()))
    out=[]
    for row in rows:
        r=deepcopy(row); cid=r['cis_id']; v=r['candidate_verdict']; reason=r['reason_code']; app=evidence['controls'][cid]['applicability']['status']
        if v not in VERDICTS or r['baseline_verdict'] not in VERDICTS or r['retained_verdict']!=r['baseline_verdict']: raise ValueError('Invalid candidate contract')
        blockers=[]
        if app!=r['applicability'] or app=='CONFLICT': blockers.append('APPLICABILITY_CONFLICT')
        elif v=='NOT_APPLICABLE':
            if app!='NOT_APPLICABLE' or cid not in approved: blockers.append('NA_NOT_ATTESTED')
        elif app!='APPLICABLE': blockers.append('APPLICABILITY_UNVERIFIED')
        elif v in ('PASS','FAIL') and reason in PARTIAL_PROOF: blockers.append('PREDICATE_REVIEW_REQUIRED')
        elif v=='PASS' and cid in UNIVERSAL and cid not in covered: blockers.append('INVENTORY_COVERAGE_UNVERIFIED')
        if v=='PASS' and cid=='2.3.1.4':
            ntp=doc['system']['ntp']; trusted=set(ntp.get('trusted_key_ids') or [])
            if any(s.get('authentication_key_id') not in trusted for s in ntp.get('servers') or []): blockers.append('NTP_TRUST_NOT_ESTABLISHED')
        if v=='PASS' and cid=='2.4.2': blockers.append('AAA_PROTOCOL_SOURCE_COVERAGE_REQUIRED')
        if v=='UNKNOWN': blockers.append(reason)
        guarded='UNKNOWN' if blockers else v
        r.update(candidate_verdict_before_guard=v, candidate_verdict=guarded, guard_blockers=list(dict.fromkeys(blockers)), guard_changed=guarded!=v, applicability=app)
        out.append(r)
    counts={v:sum(r['candidate_verdict']==v for r in out) for v in sorted(VERDICTS)}
    return {'mode':'GUARDED_CANDIDATE_ONLY','automatic_application':False,'verdict_changes_authorized':False,'controls':out,'summary':{'candidate_verdicts':counts,'guard_changes':sum(r['guard_changed'] for r in out),'transitions':dict(Counter(r['candidate_verdict_before_guard']+'->'+r['candidate_verdict'] for r in out))}}
