"""Fail-closed documentary activation gate. Does not mutate IR or registry."""
from .registry import Registry
from .context import AuditContext

# Empty until exact source, scope and CIS semantics are independently reviewed.
APPROVED_PROFILES = ()

def assess_default(cis_id, context, observation, *, absence_verified=False):
    if not isinstance(context, AuditContext):
        raise TypeError('Expected AuditContext')
    if type(absence_verified) is not bool:
        raise ValueError('absence_verified must be boolean')
    row = Registry().get(cis_id)
    if hasattr(observation, 'to_dict'):
        observation = observation.to_dict()
    if not isinstance(observation, dict) or observation.get('cis_id') != cis_id:
        raise ValueError('Observation identity mismatch')
    reasons = []
    if row['candidate_default'] is None: reasons.append('NO_CANDIDATE')
    if not any(p == (cis_id, context.platform, context.software_version) for p in APPROVED_PROFILES): reasons.append('NO_APPROVED_EXACT_PROFILE')
    if context.os_family_attested != 'ios' or not context.ios15_version_candidate: reasons.append('OS_UNVERIFIED')
    if not context.platform: reasons.append('PLATFORM_UNKNOWN')
    if context.configuration_scope != 'COMPLETE_DECLARED' or not context.completeness_verified: reasons.append('COVERAGE_UNVERIFIED')
    if not absence_verified: reasons.append('ABSENCE_UNVERIFIED')
    if context.conflicts: reasons.append('CONTEXT_CONFLICT')
    if observation.get('status') != 'DEFAULT_BLOCKED': reasons.append('NOT_A_DEFAULT_REQUEST')
    if observation.get('configured_value') is not None or observation.get('effective_value') is not None: reasons.append('VALUE_ALREADY_OBSERVED')
    # This release is deliberately non-activating, even if caller supplies attestations.
    reasons.append('ACTIVATION_DISABLED_IN_THIS_RELEASE')
    return {'cis_id':cis_id,'authorized':False,'effective_default':None,'blockers':reasons}

def review_inventory():
    registry=Registry()
    return [{'cis_id':i,'candidate_kind':registry.get(i)['candidate_kind'], 'documentary_status':registry.get(i)['validation_phase26']['status'], 'authorized':False} for i in registry.ids()]
