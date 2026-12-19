"""Cross-component observation gate; no changes to production audit."""
import copy
import json
import unittest
from pathlib import Path
from cisco_defaults.effective_resolver import EffectiveValuesResolver
from cisco_defaults.registry import Registry
from schemas.router_contract_v1 import RouterContractV1
from audit_engine.cis90_all import evaluate_cis90


def canonical():
    return RouterContractV1.model_validate({name: ('1.0.0' if name == 'contract_version' else None if name in ('interfaces','interface_aggregations','network_instances') else {}) for name in RouterContractV1.model_fields}).model_dump(mode='json')

class GlobalValidation(unittest.TestCase):
    def setUp(self):
        self.r = EffectiveValuesResolver()
        self.ir = canonical()
    def test_catalog_alignment(self):
        catalog=json.loads((Path(__file__).resolve().parents[1]/'cis90_etape1_referentiel/CIS90_87_FORMALISATION_COMPLETE.json').read_text(encoding='utf-8'))
        self.assertEqual(set(Registry().ids()), {x['cis_id'] for x in catalog['automated_controls']})
    def test_engine_alignment(self):
        self.assertEqual(set(self.r.resolve(self.ir)['controls']), {x['cis_id'] for x in evaluate_cis90(self.ir)['automated']})
    def test_manual_separate(self):
        self.assertEqual({x['cis_id'] for x in evaluate_cis90(self.ir)['manual']}, {'3.1.2','3.2.1','3.2.2'})
    def test_partial_and_complete_non_regression(self):
        for partial in (True, False):
            for aaa in (None,True,False):
                ir=canonical(); ir['system']['aaa']['enabled']=aaa
                before=copy.deepcopy(ir); baseline=evaluate_cis90(ir,partial_config=partial)
                report=self.r.resolve(ir,partial_config=partial)
                self.assertEqual(ir,before)
                self.assertEqual(evaluate_cis90(ir,partial_config=partial),baseline)
                self.assertEqual(len(report['controls']),87)
    def test_no_activation_all_modes(self):
        for partial in (True,False):
            out=self.r.resolve(self.ir,partial_config=partial)
            self.assertEqual(out['mode'],'OBSERVATION_ONLY')
            self.assertIs(out['automatic_application'],False)
            for row in out['controls'].values():
                for obs in row['observations']:
                    self.assertIs(obs['automatic_application'],False)
    def test_reproducible_serializable(self):
        self.assertEqual(json.dumps(self.r.resolve(self.ir),sort_keys=True),json.dumps(self.r.resolve(self.ir),sort_keys=True))
    def test_four_legacy_verdicts(self):
        seen=set()
        for partial in (True,False):
            for aaa in (None,True,False):
                ir=canonical(); ir['system']['aaa']['enabled']=aaa
                seen.update(x['status'] for x in evaluate_cis90(ir,partial_config=partial)['automated'])
        self.assertEqual(seen,{'PASS','FAIL','UNKNOWN','NOT_APPLICABLE'})
    def test_unapproved_na_blocked(self):
        self.assertEqual(self.r.resolve(self.ir,verified_scope={'bgp':False})['controls']['3.3.4.1']['applicability']['status'],'UNDETERMINED')
    def test_approved_na_is_intermediate_only(self):
        old=evaluate_cis90(self.ir)
        out=self.r.resolve(self.ir,verified_scope={'bgp':False},approved_exceptions=['3.3.4.1'])
        self.assertEqual(out['controls']['3.3.4.1']['applicability']['status'],'NOT_APPLICABLE')
        self.assertEqual(evaluate_cis90(self.ir),old)
    def test_model_dict_parity(self):
        self.assertEqual(self.r.resolve(self.ir),self.r.resolve(RouterContractV1.model_validate(self.ir)))
