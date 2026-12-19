import unittest
from copy import deepcopy
from cisco_defaults.context import build_context
from cisco_defaults.inheritance_resolver import observe_inheritance

class TestInheritance(unittest.TestCase):
    def setUp(self):
        self.ir={'system':{'aaa':{'enabled':True,'authentication_method_lists':[{'name':'default','service':'login','methods':[{'method':'local'}]}]},'management':{'lines':[{'name':'vty 0 4'}]}},'routing':{'eigrp':[{'mode':'named','name':'LAB','address_families':[{'afi':'ipv4','autonomous_system':100,'interface_settings':[{'interface':'default','authentication':{'method':'md5','key_chain_reference':'LAB'}},{'interface':'Gi0/0'}]}]}],'ospf':[{'identifier':'1','version':2,'areas':[{'area_id':'0','interfaces':['Gi0/0'],'authentication':{'method':'message_digest'}}],'interface_settings':[{'interface':'Gi0/0'}]}],'bgp':[{'local_as':65000,'neighbors':[{'peer':'192.0.2.2','inherited_group':'G'}],'peer_groups':[{'name':'G','authentication':{'secret_configured':True}}]}]}}
        self.e={'process':'LAB','afi':'ipv4','autonomous_system':100,'interface':'Gi0/0'}; self.o={'process':'1','area':'0','interface':'Gi0/0'}; self.b={'local_as':65000,'peer':'192.0.2.2'}
    def obs(self,p,s,k,verified=True): return observe_inheritance(self.ir,build_context(self.ir),protocol=p,scope=s,parameter=k,local_scope_verified=verified)
    def test_aaa_default(self): self.assertEqual(self.obs('aaa',{'line':'vty 0 4'},'method_list').effective_value,'default')
    def test_aaa_coverage(self): self.assertEqual(self.obs('aaa',{'line':'vty 0 4'},'method_list',False).status,'UNKNOWN')
    def test_aaa_disabled(self):
        self.ir['system']['aaa']['enabled']=False; self.assertEqual(self.obs('aaa',{'line':'vty 0 4'},'method_list').status,'UNKNOWN')
    def test_eigrp_mode(self): self.assertEqual(self.obs('eigrp',self.e,'method').effective_value,'md5')
    def test_eigrp_chain(self): self.assertEqual(self.obs('eigrp',self.e,'key_chain_reference').effective_value,'LAB')
    def test_eigrp_override(self):
        self.ir['routing']['eigrp'][0]['address_families'][0]['interface_settings'][1]['authentication']={'method':'hmac-sha-256'}; self.assertEqual(self.obs('eigrp',self.e,'method').effective_value,'hmac-sha-256')
    def test_eigrp_removal(self):
        self.ir['routing']['eigrp'][0]['address_families'][0]['interface_settings'][1]['authentication']={'mode_setting':'removed'}; self.assertEqual(self.obs('eigrp',self.e,'method').status,'UNKNOWN')
    def test_eigrp_wrong_as(self): self.assertEqual(self.obs('eigrp',{**self.e,'autonomous_system':200},'method').status,'UNKNOWN')
    def test_ospf_area(self): self.assertEqual(self.obs('ospf',self.o,'method').effective_value,'message_digest')
    def test_ospf_override(self):
        self.ir['routing']['ospf'][0]['interface_settings'][0]['authentication']={'method':'none'}; self.assertEqual(self.obs('ospf',self.o,'method').effective_value,'none')
    def test_ospf_membership(self):
        self.ir['routing']['ospf'][0]['areas'][0]['interfaces']=[]; self.assertEqual(self.obs('ospf',self.o,'method').status,'UNKNOWN')
    def test_bgp_group(self): self.assertIs(self.obs('bgp',self.b,'secret_configured').effective_value,True)
    def test_bgp_false(self):
        self.ir['routing']['bgp'][0]['neighbors'][0]['authentication']={'secret_configured':False}; self.assertIs(self.obs('bgp',self.b,'secret_configured').effective_value,False)
    def test_bgp_cycle(self):
        self.ir['routing']['bgp'][0]['peer_groups'][0]={'name':'G','inherited_group':'G'}; self.assertEqual(self.obs('bgp',self.b,'secret_configured').blockers,('INHERITANCE_CYCLE',))
    def test_bgp_other_context(self):
        self.ir['routing']['bgp'].append({'local_as':65001,'peer_groups':[{'name':'G','authentication':{'secret_configured':False}}]}); self.assertIs(self.obs('bgp',self.b,'secret_configured').effective_value,True)
    def test_bgp_missing_group(self):
        self.ir['routing']['bgp'][0]['peer_groups']=[]; self.assertEqual(self.obs('bgp',self.b,'secret_configured').status,'UNKNOWN')
    def test_bgp_af_deferred(self):
        self.ir['routing']['bgp'][0]['address_families']=[{}]; self.assertEqual(self.obs('bgp',self.b,'secret_configured').status,'UNKNOWN')
    def test_no_mutation(self):
        before=deepcopy(self.ir); r=self.obs('bgp',self.b,'secret_configured'); self.assertEqual(self.ir,before); self.assertFalse(r.automatic_application)
