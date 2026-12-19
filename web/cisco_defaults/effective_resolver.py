"""Observation-only orchestration on one IR snapshot; no CIS verdict changes."""
from copy import deepcopy
from dataclasses import asdict
from .registry import Registry
from .context import build_context
from .boolean_resolver import observe_boolean
from .numeric_resolver import observe_numeric, SCALAR_IDS as NUMERIC_GLOBAL
from .textual_resolver import observe_textual, SUPPORTED
from .inheritance_resolver import observe_inheritance
from .dependency_resolver import observe_dependency
from .evidence_resolver import observe_evidence
from .applicability_resolver import resolve_all

FACTS={'2.1.1.1.4':'ssh_timeout_seconds','2.1.1.1.5':'ssh_authentication_retries','2.2.1':'logging_enabled'}

class EffectiveValuesResolver:
    def __init__(self, registry=None):
        self.registry=registry if registry is not None else Registry()

    def resolve(self, ir, *, partial_config=True, os_family_attested=None,
                operational_evidence=None, outputs=None, collected_at=None, now=None,
                verified_scope=None, approved_exceptions=(), scopes=None,
                inheritance_requests=(), dependency_requests=()):
        if hasattr(ir,'model_dump'): ir=ir.model_dump(mode='json')
        if not isinstance(ir,dict): raise TypeError('IR object required')
        ir=deepcopy(ir)
        context=build_context(ir,partial_config=partial_config,os_family_attested=os_family_attested,operational_evidence=operational_evidence)
        evidence=observe_evidence(ir,outputs,collected_at=collected_at,now=now) if outputs is not None else None
        applicability=resolve_all(ir,context,verified_scope=verified_scope,approved_exceptions=approved_exceptions,registry=self.registry)
        scopes={} if scopes is None else scopes
        if not isinstance(scopes,dict) or set(scopes)-set(self.registry.ids()): raise ValueError('Invalid scopes')
        rows={}
        for cid in self.registry.ids():
            rule=self.registry.get(cid); candidate=rule['candidate_default']; observations=[]
            fact=(evidence or {}).get('facts',{}).get(FACTS.get(cid),{})
            observed=fact.get('value') if fact.get('status')=='OBSERVED' else None
            if fact.get('status') in ('CONFLICT','CONFLICT_OR_INVALID'):
                observations=[{'status':'CONFLICT','effective_value':None,'blockers':['OPERATIONAL_CONFLICT'],'automatic_application':False}]
            elif type(candidate) is bool:
                observations=[observe_boolean(cid,ir,context,registry=self.registry,observed=observed).to_dict()]
            elif type(candidate) in (int,str):
                fn=observe_numeric if type(candidate) is int else observe_textual
                requested=scopes.get(cid,[None])
                if not isinstance(requested,list) or not requested: raise ValueError('Scopes must be nonempty lists')
                for scope in requested:
                    observations.append(fn(cid,ir,context,scope=scope,observed=observed,registry=self.registry).to_dict())
            else:
                observations=[{'status':'DEFERRED_SCOPE','effective_value':None,'blockers':['NON_SCALAR_OR_UNDOCUMENTED'],'automatic_application':False}]
            rows[cid]={'applicability':asdict(applicability[cid]),'observations':observations}
        inherited=[observe_inheritance(ir,context,**r).to_dict() for r in inheritance_requests]
        dependencies=[observe_dependency(ir,context,**r).to_dict() for r in dependency_requests]
        return {'mode':'OBSERVATION_ONLY','automatic_application':False,'context':context.to_dict(),'controls':rows,'evidence':evidence,'inheritance':inherited,'dependencies':dependencies}
