import unittest
from audit import audit,CAT,MANUAL,ADV_MANUAL

def node(n,a,l,ctx=(),block=False):return dict(name=n,args=a,line=l,source='test.conf',context=list(ctx),is_block=block)
def ir(v,ds,full=True):return dict(device={'vendor':v},directives=ds,context_complete=full,issues=[],reference_dependencies=[],classification_diagnostics=[])
def verdict(v,ds,k,full=True):return next(x['status'] for x in audit(ir(v,ds,full)) if x['id']==k)
class Test(unittest.TestCase):
 def test_catalog(self):
  self.assertEqual(len(CAT),66);self.assertEqual(len({x['id'] for x in CAT}),66)
  for v,n in [('squid',20),('nginx',46)]:self.assertEqual(len(audit(ir(v,[]))),n)
 def test_squid(self):
  a=node('http_access',['allow','all'],1);d=node('http_access',['deny','all'],2)
  for ds,k,w in [([a,d],'SQ-01','FAIL'),([a,d],'SQ-02','PASS'),([a,d],'SQ-04','FAIL'),([a,d],'SQ-05','FAIL'),([d],'SQ-04','PASS'),([node('tls_outgoing_options',['flags=DONT_VERIFY_PEER'],1)],'SQ-17','FAIL'),([node('tls_outgoing_options',['min-version=1.2'],1)],'SQ-18','PASS'),([node('forwarded_for',['delete'],1)],'SQ-20','PASS'),([node('forwarded_for',['on'],1)],'SQ-20','FAIL')]:
   with self.subTest(k=k,w=w):self.assertEqual(verdict('squid',ds,k),w)
  self.assertEqual(verdict('squid',[a,d],'SQ-04',False),'UNKNOWN')
 def test_overlap_witness(self):
  ds=[node('acl',['staff','src','192.0.2.0/24'],1),node('acl',['blocked','dstdomain','.blocked.example'],2),node('http_access',['allow','staff'],3),node('http_access',['deny','blocked'],4),node('http_access',['deny','all'],5)]
  r=next(x for x in audit(ir('squid',ds)) if x['id']=='SQ-05');self.assertEqual(r['status'],'FAIL');self.assertEqual(r['witnesses'][0]['request']['host'],'blocked.example')
  self.assertEqual(verdict('squid',ds[:2]+[ds[3],ds[2],ds[4]],'SQ-05'),'PASS')
 def test_nginx(self):
  h='http @test.conf:1';s='server @test.conf:2';base=[node('http',[],1,block=True),node('server',[],2,[h],True)]
  for n,a,k,w in [('server_tokens',['off'],'2.5.1','PASS'),('server_tokens',['on'],'2.5.1','FAIL'),('send_timeout',['10s'],'2.4.4','PASS'),('send_timeout',['11s'],'2.4.4','FAIL'),('autoindex',['on'],'EXT-02','FAIL'),('client_max_body_size',['20m'],'5.2.2','FAIL'),('client_max_body_size',['2m'],'5.2.2','PASS'),('access_log',['off'],'3.2','FAIL'),('listen',['8080'],'2.4.1','PASS'),('listen',['9999'],'2.4.1','FAIL'),('listen',['443','ssl'],'EXT-01','PASS')]:
   with self.subTest(k=k,w=w):self.assertEqual(verdict('nginx',base+[node(n,a,3,[h,s])],k),w)
  self.assertEqual(verdict('nginx',base,'2.5.1',False),'UNKNOWN')
  tls=base+[node('listen',['443','ssl'],3,[h,s]),node('ssl_session_tickets',['off'],4,[h,s])]
  self.assertEqual(verdict('nginx',tls,'4.1.11'),'FAIL');self.assertEqual(verdict('nginx',tls,'4.1.7'),'FAIL')
if __name__=='__main__':unittest.main(verbosity=2)
