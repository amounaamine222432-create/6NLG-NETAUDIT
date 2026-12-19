import unittest
from test_integrated import node,ir,verdict
from audit import audit
class Corrections(unittest.TestCase):
 def test_network_overlap(self):
  ds=[node('acl',['staff','src','10.0.0.0/8'],1),node('acl',['restricted','src','10.2.0.0/16'],2),node('http_access',['allow','staff'],3),node('http_access',['deny','restricted'],4),node('http_access',['deny','all'],5)]
  self.assertEqual(verdict('squid',ds,'SQ-04'),'FAIL');self.assertEqual(verdict('squid',ds,'SQ-05'),'FAIL')
  self.assertEqual(verdict('squid',ds[:2]+[ds[3],ds[2],ds[4]],'SQ-05'),'PASS')
 def test_defaults(self):
  v=ir('squid',[]);v['kind']='synthetic';r={x['id']:x for x in audit(v)}
  self.assertEqual(r['SQ-19']['status'],'PASS');self.assertEqual(r['SQ-18']['status'],'FAIL');self.assertEqual(verdict('squid',[],'SQ-19'),'UNKNOWN')
 def test_nginx(self):
  h='http @test.conf:1';s='server @test.conf:2';base=[node('http',[],1,block=True),node('server',[],2,[h],True)]
  ds=base+[node('listen',['80'],3,[h,s]),node('proxy_pass',['http://backend'],4,[h,s])]
  for k in ('2.4.2','3.4','5.1.2'):self.assertEqual(verdict('nginx',ds,k),'FAIL')
  self.assertEqual(verdict('nginx',base+[node('return',['444'],3,[h,s])],'2.4.2'),'PASS')
 def test_unsupported(self):
  ds=[node('acl',['u','proxy_auth','named-user'],1),node('http_access',['allow','u'],2),node('http_access',['deny','all'],3)]
  self.assertEqual(verdict('squid',ds,'SQ-05'),'UNKNOWN')
if __name__=='__main__':unittest.main(verbosity=2)
