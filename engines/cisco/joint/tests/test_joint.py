import copy, json, pathlib, tempfile, unittest, zipfile, sys
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
import joint as j
class JointTest(unittest.TestCase):
 @classmethod
 def setUpClass(cls):
  p=j.ROOT/'reports_local/smoke'
  cls.reg=j.load(p/'registry.json');cls.nd=j.load(p/'ndts/audit.json');cls.ir=j.load(p/'ndts/ir.json');cls.tem=j.load(p/'ndts/temporal_audit.json');cls.cis=j.load(p/'cis/smoke/partial.json')
 def fresh(self):return copy.deepcopy((self.reg,self.nd,self.ir,self.tem))
 def report(self,report=None):return [{'target':['T00','R1'],'sha256':'a'*64,'report':copy.deepcopy(report or self.cis)}]
 def combine(self,reg=None,nd=None,ir=None,tem=None,cis=None,targets=None):
  return j.combine(reg or self.reg,nd or self.nd,ir or self.ir,self.tem if tem is None else tem,self.report() if cis is None else cis,[('T00','R1')] if targets is None else targets)
 def get(self,r,k):return next(x for x in r['controls'] if x['id']==k)
 def test_aggregate_empty(self):self.assertEqual(j.aggregate([]),'UNKNOWN')
 def test_aggregate_failure(self):self.assertEqual(j.aggregate(['PASS','UNKNOWN','FAIL']),'FAIL')
 def test_aggregate_unknown(self):self.assertEqual(j.aggregate(['PASS','UNKNOWN']),'UNKNOWN')
 def test_aggregate_no_instance(self):self.assertEqual(j.aggregate(['PASS','NO_INSTANCE']),'UNKNOWN')
 def test_aggregate_pass(self):self.assertEqual(j.aggregate(['PASS','NOT_APPLICABLE']),'PASS')
 def test_aggregate_na(self):self.assertEqual(j.aggregate(['NOT_APPLICABLE']),'NOT_APPLICABLE')
 def test_invalid_verdict(self):
  with self.assertRaises(ValueError):j.aggregate(['COMPLIANT'])
 def test_counts(self):
  r=self.combine();self.assertEqual(r['catalog_count'],200);self.assertEqual(sum(r['counts'].values()),200);self.assertEqual(r['counts']['MANUAL'],3)
 def test_manual_no_details(self):self.assertTrue(all(x['details']==[] for x in self.combine()['controls'] if x['manual']))
 def test_no_cis_config(self):
  r=self.combine(cis=[]);self.assertEqual(r['cis_targets_executed'],0);self.assertTrue(all(x['verdict']=='UNKNOWN' for x in r['controls'] if x['engine']=='CIS90' and not x['manual']))
 def test_missing_target_prevents_pass(self):
  p=copy.deepcopy(self.cis);x=p['controls'][0];old=x['status'];x['status']=x['conditional_status']='PASS';p['counts'][old]-=1;p['counts']['PASS']+=1;p['conditional_counts']=dict(p['counts'])
  r=self.combine(cis=self.report(p),targets=[('T00','R1'),('T00','R2')]);self.assertEqual(self.get(r,'CIS-'+x['cis_id'])['verdict'],'UNKNOWN')
 def test_cis_duplicate_targets(self):
  with self.assertRaises(ValueError):self.combine(cis=self.report()+self.report())
 def test_cis_wrong_scope(self):
  with self.assertRaises(ValueError):self.combine(targets=[('T01','R1')])
 def test_cis_missing_control(self):
  p=copy.deepcopy(self.cis);p['controls'].pop()
  with self.assertRaises(ValueError):self.combine(cis=self.report(p))
 def test_cis_count_mismatch(self):
  p=copy.deepcopy(self.cis);p['counts']['PASS']+=1
  with self.assertRaises(ValueError):self.combine(cis=self.report(p))
 def test_cis_unlabelled_conditional(self):
  p=copy.deepcopy(self.cis);p['controls'][0]['conditional_status']='PASS'
  with self.assertRaises(ValueError):self.combine(cis=self.report(p))
 def test_catalog_duplicate(self):
  r=copy.deepcopy(self.reg);r[0]=r[1]
  with self.assertRaises(ValueError):self.combine(reg=r)
 def test_ndts_missing_rule(self):
  r,n,i,t=self.fresh();n['networks'][0]['rules'].pop()
  with self.assertRaises(ValueError):self.combine(nd=n)
 def test_ndts_duplicate_rule(self):
  r,n,i,t=self.fresh();n['networks'][0]['rules'][0]=n['networks'][0]['rules'][1]
  with self.assertRaises(ValueError):self.combine(nd=n)
 def test_ndts_wrong_snapshot(self):
  r,n,i,t=self.fresh();n['networks'][0]['snapshot']='T99'
  with self.assertRaises(ValueError):self.combine(nd=n)
 def test_ndts_dangling_reference(self):
  r,n,i,t=self.fresh();n['networks'][0]['rules'][0]['instances'][0]['refs']=[{'source_id':'absent'}]
  with self.assertRaises(ValueError):self.combine(nd=n)
 def test_ndts_scope_not_promoted(self):
  r=self.combine();x=self.get(r,'NDTS-1.1');self.assertEqual(x['verdict'],'UNKNOWN');self.assertTrue(any(i['verdict']=='PASS' for d in x['details'] for i in d['instances']))
 def test_temporal_failure(self):self.assertEqual(self.get(self.combine(),'NDTS-10.1')['verdict'],'FAIL')
 def test_temporal_pass_instance_not_global(self):self.assertEqual(self.get(self.combine(),'NDTS-10.2')['verdict'],'UNKNOWN')
 def test_temporal_absent(self):self.assertEqual(self.get(self.combine(tem={}),'NDTS-10.1')['verdict'],'UNKNOWN')
 def test_temporal_dangling(self):
  t=copy.deepcopy(self.tem);t['instances'][0]['refs']=[{'source_id':'absent'}]
  with self.assertRaises(ValueError):self.combine(tem=t)
 def test_temporal_duplicate(self):
  t=copy.deepcopy(self.tem);t['instances'].append(t['instances'][0])
  with self.assertRaises(ValueError):self.combine(tem=t)
 def test_duplicate_json_keys(self):
  with self.assertRaises(ValueError):json.loads('{"x":1,"x":2}',object_pairs_hook=j.unique)
 def test_path_escape(self):
  with tempfile.TemporaryDirectory() as d:
   with self.assertRaises(ValueError):j.safe_path(pathlib.Path(d),'../escape')
 def test_zip_escape(self):
  with tempfile.TemporaryDirectory() as d:
   p=pathlib.Path(d)
   with zipfile.ZipFile(p/'x.zip','w') as z:z.writestr('../escape','bad')
   with self.assertRaises(ValueError):j.extract(p/'x.zip',p/'out')
 def test_unattested_pass_not_promoted(self):
  p=copy.deepcopy(self.cis);x=p['controls'][0];old=x['status'];x['status']=x['conditional_status']='PASS';p['counts'][old]-=1;p['counts']['PASS']+=1;p['conditional_counts']=dict(p['counts']);c=self.report(p);c[0]['provenance']='UNATTESTED_CAPTURE';self.assertEqual(self.get(self.combine(cis=c),'CIS-'+x['cis_id'])['verdict'],'UNKNOWN')
if __name__=='__main__':unittest.main()
