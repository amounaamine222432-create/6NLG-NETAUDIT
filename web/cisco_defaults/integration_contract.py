"""Phase 5.1: strict shared snapshot and observation-only interface."""
from copy import deepcopy
import hashlib
import json
from pydantic import ValidationError
from schemas.router_contract_v1 import RouterContractV1
from audit_engine.cis90_all import evaluate_cis90
from .effective_resolver import EffectiveValuesResolver
from .registry import Registry

VERDICTS = {'PASS','FAIL','UNKNOWN','NOT_APPLICABLE'}
MANUAL = {'3.1.2','3.2.1','3.2.2'}

class InterfaceContractError(ValueError):
    pass

def prepare_snapshot(ir):
    if isinstance(ir, RouterContractV1):
        ir = ir.model_dump(mode='json')
    if not isinstance(ir, dict):
        raise InterfaceContractError('Expected canonical IR object')
    try:
        return RouterContractV1.model_validate(deepcopy(ir)).model_dump(mode='json')
    except ValidationError as exc:
        # Do not include input values (potential secrets).
        locations = ['.'.join(map(str,e['loc'])) for e in exc.errors(include_input=False)]
        raise InterfaceContractError('Invalid canonical IR fields: '+', '.join(locations)) from None

def validate_outputs(audit, report):
    expected = set(Registry().ids())
    rows = audit['automated']
    if len(rows)!=87 or {r['cis_id'] for r in rows} != expected:
        raise InterfaceContractError('Automated audit coverage mismatch')
    if any(r['status'] not in VERDICTS for r in rows):
        raise InterfaceContractError('Invalid CIS verdict')
    manual = audit['manual']
    if len(manual)!=3 or {r['cis_id'] for r in manual} != MANUAL:
        raise InterfaceContractError('Manual audit coverage mismatch')
    if set(report['controls']) != expected:
        raise InterfaceContractError('Resolver coverage mismatch')
    if report['mode']!='OBSERVATION_ONLY' or report['automatic_application'] is not False:
        raise InterfaceContractError('Resolver activation forbidden')
    for row in report['controls'].values():
        if not row['observations'] or any(o['automatic_application'] is not False for o in row['observations']):
            raise InterfaceContractError('Unsafe observation')
        if row['applicability']['status'] not in {'APPLICABLE','NOT_APPLICABLE','UNDETERMINED','CONFLICT'}:
            raise InterfaceContractError('Invalid applicability')

def verify_interface(ir, *, partial_config=True, operational_evidence=None):
    """Run both consumers separately; return only interface metadata, no new verdict."""
    if type(partial_config) is not bool:
        raise InterfaceContractError('partial_config must be boolean')
    snapshot = prepare_snapshot(ir)
    serialized = json.dumps(snapshot, sort_keys=True, ensure_ascii=False, allow_nan=False)
    evidence = deepcopy(operational_evidence)
    audit = evaluate_cis90(deepcopy(snapshot), partial_config=partial_config, operational_evidence=deepcopy(evidence))
    report = EffectiveValuesResolver().resolve(deepcopy(snapshot), partial_config=partial_config, operational_evidence=deepcopy(evidence))
    validate_outputs(audit, report)
    return {'interface_version':'1.0.0','ir_contract_version':snapshot['contract_version'], 'snapshot_sha256':hashlib.sha256(serialized.encode()).hexdigest(), 'partial_config':partial_config,'automated_controls':87,'manual_controls':3,'resolver_controls':87,'mode':'OBSERVATION_ONLY','automatic_application':False,'verdict_changes_authorized':False}
