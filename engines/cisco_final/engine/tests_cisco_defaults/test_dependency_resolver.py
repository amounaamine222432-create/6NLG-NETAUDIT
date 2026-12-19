import unittest
from copy import deepcopy
from cisco_defaults.context import build_context
from cisco_defaults.dependency_resolver import observe_dependency

class TestDependency(unittest.TestCase):
    def setUp(self):
        self.ir={'system':{'ntp':{'authentication_keys':[{'key_id':10,'secret_configured':True}],'trusted_key_ids':[10]},'snmp':{'groups':[{'name':'G','version':'3','security_level':'priv'}]},'aaa':{'server_groups':[{'name':'G','protocol':'radius','servers':[{'name':'R'}]}],'servers':[{'name':'R','protocol':'radius','address':'192.0.2.1'}]}},'security':{'acls':[{'name':'A','family':'ipv4'}]},'interfaces':[{'name':'Loopback0','kind':'loopback','ipv4':{'addresses':[{'address':'192.0.2.1','prefix_length':32}]}},{'name':'Gi0/0','kind':'physical'}],'routing':{'key_chains':[{'name':'K','keys':[{'identifier':1,'secret_configured':True}]}],'ospf':[{'identifier':'1','version':2,'areas':[{'area_id':'0','interfaces':['Gi0/0']}]}],'bgp':[{'local_as':65000,'neighbors':[{'peer':'192.0.2.2','inherited_group':'G'}],'peer_groups':[{'name':'G'}]}]}}
    def obs(self,dep,verified=False,**scope):
        return observe_dependency(self.ir,build_context(self.ir),dependency=dep,scope=scope,inventory_verified=verified)
    def test_acl(self): self.assertEqual(self.obs('snmp_acl',acl='A').status,'SATISFIED')
    def test_acl_missing_partial(self): self.assertEqual(self.obs('snmp_acl',acl='B').status,'UNKNOWN')
    def test_acl_missing_verified(self): self.assertEqual(self.obs('snmp_acl',True,acl='B').status,'BROKEN')
    def test_acl_duplicate(self):
        self.ir['security']['acls']*=2; self.assertEqual(self.obs('snmp_acl',acl='A').status,'UNKNOWN')
    def test_group(self): self.assertEqual(self.obs('snmp_group',group='G').status,'SATISFIED')
    def test_ntp(self): self.assertEqual(self.obs('ntp_trusted_key',key_id=10).status,'SATISFIED')
    def test_ntp_untrusted(self):
        self.ir['system']['ntp']['trusted_key_ids']=[]; self.assertEqual(self.obs('ntp_trusted_key',True,key_id=10).status,'BROKEN')
    def test_ntp_missing_secret(self):
        self.ir['system']['ntp']['authentication_keys'][0]['secret_configured']=False; self.assertEqual(self.obs('ntp_key',key_id=10).status,'BROKEN')
    def test_ntp_bool_id(self): self.assertEqual(self.obs('ntp_key',key_id=True).status,'UNKNOWN')
    def test_loopback(self): self.assertEqual(self.obs('source_interface',interface='Loopback0').status,'SATISFIED')
    def test_physical(self): self.assertEqual(self.obs('source_interface',interface='Gi0/0').status,'BROKEN')
    def test_chain(self): self.assertEqual(self.obs('routing_key_chain',True,chain='K').status,'SATISFIED')
    def test_chain_partial(self): self.assertEqual(self.obs('routing_key_chain',chain='K').status,'UNKNOWN')
    def test_chain_bad_key(self):
        self.ir['routing']['key_chains'][0]['keys'].append({'identifier':2,'secret_configured':False}); self.assertEqual(self.obs('routing_key_chain',chain='K').status,'BROKEN')
    def test_aaa(self): self.assertEqual(self.obs('aaa_group',True,group='G',protocol='radius').status,'SATISFIED')
    def test_aaa_wrong_protocol(self): self.assertEqual(self.obs('aaa_group',True,group='G',protocol='tacacs').status,'BROKEN')
    def test_ospf(self): self.assertEqual(self.obs('ospf_area_interface',process='1',area='0',interface='Gi0/0').status,'SATISFIED')
    def test_bgp(self): self.assertEqual(self.obs('bgp_peer_group',local_as=65000,peer='192.0.2.2').status,'SATISFIED')
    def test_bgp_cycle(self):
        self.ir['routing']['bgp'][0]['peer_groups'][0]['inherited_group']='G'; self.assertEqual(self.obs('bgp_peer_group',local_as=65000,peer='192.0.2.2').status,'UNKNOWN')
    def test_read_only(self):
        before=deepcopy(self.ir); result=self.obs('routing_key_chain',True,chain='K'); self.assertEqual(self.ir,before); self.assertFalse(result.automatic_application)
