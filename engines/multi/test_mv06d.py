import unittest,tempfile,json,datetime as dt,copy
from pathlib import Path
from mv06d import *
from mv06c import evaluate as c
P=json.loads((ROOT/'profiles_mv06c.json').read_text())
NJ='juniper-junos-compliant';NF='fortigate-compliant'
class MV06D(unittest.TestCase):
 def setUp(self):
    self.tmp=tempfile.TemporaryDirectory();self.dir=Path(self.tmp.name)/'packet'
    self.t=(ROOT/'samples_mv06c'/(NJ+'.txt')).read_text();self.p=P[NJ]['enriched'];self.id='lab-'+NJ
    write_packet(self.dir,self.t,'juniper',self.id,'positive')
 def tearDown(self):self.tmp.cleanup()
 def lab(self):return review(self.t,self.dir,self.id,self.p['cd'],self.p.get('b'),self.p.get('a'),self.p['c'])
 def obs(self,fun,rehash=True):
    f=self.dir/'observations.json';o=json.loads(f.read_text());fun(o);raw=(json.dumps(o,indent=2)+'\n').encode();f.write_bytes(raw)
    if rehash:self.man(lambda m:m.update(observations_sha256=sha(raw)))
 def man(self,fun):
    f=self.dir/'manifest.json';o=json.loads(f.read_text());fun(o);f.write_text(json.dumps(o))
 def outcomes(self):return {x['id']:x for x in self.lab()[3]['results']}
 def fact(self,i,k,v):
    self.obs(lambda o:next(x for x in o['observations'] if x['rule_id']==i)['facts'].update({k:v}))
 def real(self):
    # No real equipment: test only the review-mode software path with a fictional ID.
    self.man(lambda m:m.update(mode='REVIEWED_ATTESTATION',device_id='test-device',reviewer_id='test-reviewer',collected_at='2026-12-16T18:00:00Z',reviewed_at='2026-12-16T18:01:00Z'))
    self.id='test-device'
    return dt.datetime(2026,12,17,tzinfo=dt.timezone.utc)
 def test_positive_juniper(self):self.assertEqual(set(x['candidate_verdict'] for x in self.outcomes().values()),{'PASS'})
 def test_static_unchanged(self):self.assertEqual(self.lab()[:3],c(self.t,self.p['cd'],self.p['b'],None,self.p['c']))
 def test_qualification(self):self.assertTrue(all(x['qualification']=='HYPOTHETICAL_SYNTHETIC_ONLY' and x['actual_audit_verdict']=='UNKNOWN' for x in self.outcomes().values()))
 def test_negative(self):
    write_packet(self.dir,self.t,'juniper',self.id,'negative');self.assertEqual(set(x['candidate_verdict'] for x in self.outcomes().values()),{'FAIL'})
 def test_empty(self):
    write_packet(self.dir,self.t,'juniper',self.id,'empty');self.assertEqual(set(x['candidate_verdict'] for x in self.outcomes().values()),{'UNKNOWN'})
 def test_partial(self):
    write_packet(self.dir,self.t,'juniper',self.id,'partial');self.assertEqual(set(x['candidate_verdict'] for x in self.outcomes().values()),{'UNKNOWN'})
 def test_fortinet_all_modes(self):
    t=(ROOT/'samples_mv06c'/(NF+'.txt')).read_text();p=P[NF]['enriched']
    for k,v in [('positive','PASS'),('negative','FAIL'),('partial','UNKNOWN'),('empty','UNKNOWN')]:
     write_packet(self.dir,t,'fortinet','lab-'+NF,k)
     out=review(t,self.dir,'lab-'+NF,p['cd'],None,p['a'],p['c'])
     self.assertEqual(set(x['candidate_verdict'] for x in out[3]['results']),{v})
     self.assertEqual(out[:3],c(t,p['cd'],None,p['a'],p['c']))
 def test_na(self):
    write_packet(self.dir,self.t,'juniper',self.id,'na')
    r=self.outcomes();self.assertEqual(sum(v['candidate_verdict']=='NA' for v in r.values()),4)
 def test_na_conflict(self):
    self.fact(J+'4.9.1','ipv6_ndp_applicable',False)
    self.assertEqual(self.outcomes()[J+'4.9.1']['candidate_reason'],'CONTRADICTORY_NON_APPLICABILITY')
 def test_app_unknown(self):
    self.fact(J+'4.9.1','ipv6_ndp_applicable',None)
    self.assertEqual(self.outcomes()[J+'4.9.1']['candidate_verdict'],'UNKNOWN')
 def test_incomplete_gate(self):
    self.fact(J+'2.1','filter_inventory_complete',False)
    self.assertEqual(self.outcomes()[J+'2.1']['candidate_reason'],'INCOMPLETE_SCOPE')
 def test_false_check(self):
    self.fact(J+'2.1','authorized_traffic_passes',False)
    self.assertEqual(self.outcomes()[J+'2.1']['candidate_verdict'],'FAIL')
 def test_null_check(self):
    self.fact(J+'2.1','authorized_traffic_passes',None)
    self.assertEqual(self.outcomes()[J+'2.1']['candidate_verdict'],'UNKNOWN')
 def test_missing_rule(self):
    self.obs(lambda o:o['observations'].pop(0))
    self.assertEqual(self.outcomes()[J+'2.1']['candidate_reason'],'NO_ATTESTATION')
 def test_unknown_rule(self):
    self.obs(lambda o:o['observations'][0].update(rule_id=J+'99.99'))
    with self.assertRaises(ValueError):self.lab()
 def test_duplicate_rule(self):
    self.obs(lambda o:o['observations'].append(copy.deepcopy(o['observations'][0])))
    with self.assertRaises(ValueError):self.lab()
 def test_duplicate_evidence_id(self):
    self.obs(lambda o:o['observations'][1].update(evidence_id=o['observations'][0]['evidence_id']))
    with self.assertRaises(ValueError):self.lab()
 def test_wrong_vendor_rule(self):
    self.obs(lambda o:o['observations'][0].update(rule_id=F+'2.4.8'))
    with self.assertRaises(ValueError):self.lab()
 def test_bool_str(self):
    self.fact(J+'2.1','authorized_traffic_passes','true')
    with self.assertRaises(ValueError):self.lab()
 def test_bool_number(self):
    self.fact(J+'2.1','authorized_traffic_passes',1)
    with self.assertRaises(ValueError):self.lab()
 def test_extra_fact(self):
    self.fact(J+'2.1','unknown_field',True)
    with self.assertRaises(ValueError):self.lab()
 def test_missing_fact(self):
    self.obs(lambda o:o['observations'][0]['facts'].pop('filter_inventory_complete'))
    with self.assertRaises(ValueError):self.lab()
 def test_tampered_observation(self):
    self.obs(lambda o:o['observations'].pop(),False)
    with self.assertRaises(ValueError):self.lab()
 def test_wrong_config_hash(self):
    self.man(lambda m:m.update(config_sha256='0'*64))
    with self.assertRaises(ValueError):self.lab()
 def test_wrong_device(self):
    self.man(lambda m:m.update(device_id='lab-wrong'))
    with self.assertRaises(ValueError):self.lab()
 def test_wrong_version(self):
    self.man(lambda m:m.update(software_version='24.1'))
    with self.assertRaises(ValueError):self.lab()
 def test_wrong_vendor(self):
    self.man(lambda m:m.update(vendor='fortinet'))
    with self.assertRaises(ValueError):self.lab()
 def test_wrong_mode(self):
    self.man(lambda m:m.update(mode='PASS'))
    with self.assertRaises(ValueError):self.lab()
 def test_path_traversal(self):
    self.man(lambda m:m.update(observations_file='../observations.json'))
    with self.assertRaises(ValueError):self.lab()
 def test_invalid_date(self):
    self.man(lambda m:m.update(collected_at='2026-02-30T00:00:00Z'))
    with self.assertRaises(ValueError):self.lab()
 def test_review_before_collection(self):
    self.man(lambda m:m.update(reviewed_at='2026-12-15T00:00:00Z'))
    with self.assertRaises(ValueError):self.lab()
 def test_duplicate_json_key(self):
    f=self.dir/'manifest.json';f.write_text(f.read_text().replace('{','{"mode":"LAB_SYNTHETIC",',1))
    with self.assertRaises(ValueError):self.lab()
 def test_review_mode_no_lab_profiles(self):
    self.real()
    with self.assertRaises(ValueError):self.lab()
 def test_review_mode_label_and_actual(self):
    now=self.real();r=review(self.t,self.dir,self.id,now=now)
    self.assertEqual(r[:3],c(self.t))
    self.assertTrue(all(x['qualification']=='HUMAN_ATTESTATION_CANDIDATE_NOT_AUTHENTICATED' for x in r[3]['results']))
    self.assertFalse(r[3]['evidence_truth_independently_verified'])
 def test_review_encryption_contradiction(self):
    now=self.real();self.obs(lambda o:[x.update(artifact_sha256='a'*64) for x in o['observations']]);r=review(self.t,self.dir,self.id,now=now)
    self.assertEqual(next(x for x in r[3]['results'] if x['id']==J+'6.14')['candidate_reason'],'STATIC_CONTRADICTION_OR_UNSUPPORTED_SYNTAX')
 def test_review_requires_external_hash(self):
    now=self.real();r=review(self.t,self.dir,self.id,now=now)
    self.assertEqual(next(x for x in r[3]['results'] if x['id']==J+'6.14')['candidate_reason'],'MISSING_EXTERNAL_ARTIFACT_FINGERPRINT')
 def test_invalid_external_hash(self):
    self.obs(lambda o:o['observations'][0].update(artifact_sha256='bad'))
    with self.assertRaises(ValueError):self.lab()
 def test_review_stale(self):
    self.real()
    with self.assertRaises(ValueError):review(self.t,self.dir,self.id,now=dt.datetime(2027,2,1,tzinfo=dt.timezone.utc))
 def test_review_future(self):
    self.real()
    with self.assertRaises(ValueError):review(self.t,self.dir,self.id,now=dt.datetime(2026,12,15,tzinfo=dt.timezone.utc))
 def test_review_synthetic_identity_rejected(self):
    self.man(lambda m:m.update(mode='REVIEWED_ATTESTATION'))
    with self.assertRaises(ValueError):review(self.t,self.dir,self.id,now=dt.datetime(2026,12,17,tzinfo=dt.timezone.utc))
 def test_consistency_fortinet_actual(self):
    t=(ROOT/'samples_mv06c'/(NF+'.txt')).read_text()
    self.assertFalse(consistency(t,'fortinet',F+'2.4.8','PASS'))
    self.assertFalse(consistency(t,'fortinet',F+'3.3','PASS'))
 def test_consistency_ipv6(self):
    self.assertFalse(consistency(self.t+'set interfaces lo0 unit 0 family inet6 address ::1/128\n','juniper',J+'4.9.1','NA'))
 def test_consistency_aaa_local(self):
    self.assertFalse(consistency(self.t+'set system authentication-order password\n','juniper',J+'6.3.2','PASS'))
 def test_init_and_seal(self):
    d=Path(self.tmp.name)/'review';init_review(d,self.t,'unit-device','unit-reviewer')
    with self.assertRaises(ValueError):init_review(d,self.t,'unit-device','unit-reviewer')
    f=d/'observations.json';o=json.loads(f.read_text());o['observations'][0]['facts']['filter_inventory_complete']=True;f.write_text(json.dumps(o))
    with self.assertRaises(ValueError):review(self.t,d,'unit-device')
    seal(d,self.t,'unit-device')
    r=review(self.t,d,'unit-device');self.assertEqual(r[:3],c(self.t))
 def test_seal_invalid_restores(self):
    d=Path(self.tmp.name)/'review';init_review(d,self.t,'unit-device','unit-reviewer')
    f=d/'observations.json';o=json.loads(f.read_text());o['observations'][0]['facts']['filter_inventory_complete']='bad';f.write_text(json.dumps(o))
    orig=(d/'manifest.json').read_bytes()
    with self.assertRaises(ValueError):seal(d,self.t,'unit-device')
    self.assertEqual((d/'manifest.json').read_bytes(),orig)
 def test_preserve_known(self):
    for n in (NJ,NF):
      t=(ROOT/'samples_mv06c'/(n+'.txt')).read_text();p=P[n]['enriched'];vendor=p['c']['vendor']
      write_packet(self.dir,t,vendor,'lab-'+n,'positive');r=review(t,self.dir,'lab-'+n,p['cd'],p.get('b'),p.get('a'),p['c'])
      for old,new in zip(c(t,p['cd'],p.get('b'),p.get('a'),p['c'])[2],r[2]):self.assertEqual(old,new)
if __name__=='__main__':unittest.main()
