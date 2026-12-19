import importlib.util
import unittest
from copy import deepcopy
from pathlib import Path
from tests_cisco_defaults.test_aaa_candidate import canonical
from cisco_defaults.integration_contract import prepare_snapshot
from cisco_defaults.routing_complete import evaluate
from cisco_defaults.verdicts_final import run
from normalizer.engine import normalize_captures
from parser.inventory import inventory,ancestors

EIDS=[f'3.3.1.{i}' for i in range(1,10)]
RIDS=[f'3.3.3.{i}' for i in range(1,6)]
ROOT=Path(__file__).resolve().parents[1]

def fixture():
    d=canonical()
    d['interfaces']=[dict(name=n,kind='physical',ipv4=dict(addresses=[dict(address=a,prefix_length=24)])) for n,a in [('GigabitEthernet0/0','192.0.2.1'),('GigabitEthernet0/2','203.0.113.1'),('GigabitEthernet0/3','10.0.0.1')]]
    rt=d['routing'];rt['key_chains']=[dict(name='E',keys=[dict(identifier=1,secret_configured=True)]),dict(name='R',keys=[dict(identifier=2,secret_configured=True)])]
    rt['eigrp']=[dict(mode='classic',afi='ipv4',autonomous_system=20,networks=[dict(address='192.0.2.0',wildcard_mask='0.0.0.255')]),dict(mode='named',name='NAMED',address_families=[dict(afi='ipv4',autonomous_system=21,networks=[dict(address='10.0.0.0',wildcard_mask='0.0.0.255')],interface_settings=[dict(interface='default',authentication=dict(method='md5',key_chain_reference='E')),dict(interface='GigabitEthernet0/3')])])]
    rt['eigrp_interfaces']=[dict(interface='GigabitEthernet0/0',afi='ipv4',autonomous_system=20,authentication=dict(method='md5',key_chain_reference='E'))]
    rt['rip']=[dict(declared=True,version=2,network_statements=['203.0.113.0'],interface_settings=[dict(interface='GigabitEthernet0/2',authentication=dict(method='message_digest',algorithm='md5',key_chain_reference='R'))])]
    return d

class RoutingCompletion(unittest.TestCase):
    def test_fourteen_positive(self):
        d=fixture();before=deepcopy(d);rows={r['cis_id']:r for r in run(d,partial_config=False,declare_complete=True)['controls']}
        for cid in EIDS+RIDS:
            with self.subTest(cid=cid):
                self.assertEqual(rows[cid]['conditional_status'],'PASS');self.assertTrue(rows[cid]['conditional_only']);self.assertEqual(rows[cid]['status'],'UNKNOWN')
        self.assertEqual(d,before)
    def test_partial_no_conditional(self):
        r=run(fixture());self.assertEqual(r['conditional_changes'],0)
        self.assertTrue(all(x['conditional_status']==x['status'] for x in r['controls']))
    def test_wrong_chain_not_satisfied_by_unrelated_chain(self):
        d=fixture();d['routing']['eigrp_interfaces'][0]['authentication']['key_chain_reference']='MISSING';d=prepare_snapshot(d)
        for cid in EIDS[:3]+[EIDS[7]]:self.assertEqual(evaluate(d,cid),'FAIL')
        self.assertEqual(evaluate(d,RIDS[0]),'PASS')
    def test_local_removal_blocks_inheritance(self):
        d=fixture();af=d['routing']['eigrp'][1]['address_families'][0];af['interface_settings'][1]['authentication']={'key_chain_setting':'removed','mode_setting':'removed'};d=prepare_snapshot(d)
        self.assertEqual(evaluate(d,EIDS[5]),'FAIL');self.assertEqual(evaluate(d,EIDS[6]),'FAIL')
    def test_classic_as_mismatch(self):
        d=fixture();d['routing']['eigrp_interfaces'][0]['autonomous_system']=22;d=prepare_snapshot(d);self.assertEqual(evaluate(d,EIDS[7]),'FAIL')
    def test_missing_rip_version(self):
        d=fixture();d['routing']['rip'][0].pop('version');d=prepare_snapshot(d);self.assertIsNone(evaluate(d,RIDS[4]))
    def test_wrong_rip_interface(self):
        d=fixture();d['routing']['rip'][0]['interface_settings'][0]['interface']='GigabitEthernet0/0';d=prepare_snapshot(d);self.assertEqual(evaluate(d,RIDS[3]),'FAIL')
    def test_key_secret_unknown(self):
        d=fixture();d['routing']['key_chains'][0]['keys'][0]['secret_configured']=None;d=prepare_snapshot(d);self.assertIsNone(evaluate(d,EIDS[2]))
    def test_duplicate_chain_unknown(self):
        d=fixture();d['routing']['key_chains'].append(deepcopy(d['routing']['key_chains'][0]));self.assertIsNone(evaluate(d,EIDS[0]))
    def test_rip_conflicting_versions(self):
        d=fixture();d['routing']['rip'][0]['interface_settings'][0]['receive_versions']=[1];self.assertIsNone(evaluate(prepare_snapshot(d),RIDS[4]))
    def test_vty_acl_attachment_separate_from_policy(self):
        d=canonical();d['system']['management']['lines']=[dict(name='vty 0 4',access_list='A')];d['security']['acls']=[]
        rows={r['cis_id']:r for r in run(d,partial_config=False,declare_complete=True)['controls']};self.assertEqual(rows['1.2.5']['conditional_status'],'FAIL');self.assertEqual(rows['1.2.4']['conditional_status'],'UNKNOWN')
    def test_severity_exact_conditional(self):
        d=canonical();d['system']['logging'].update(console_severity='debugging',trap_severity='errors');rows={r['cis_id']:r for r in run(d,partial_config=False,declare_complete=True)['controls']}
        for cid in ('2.2.3','2.2.5'):self.assertEqual(rows[cid]['conditional_status'],'FAIL');self.assertEqual(rows[cid]['status'],'UNKNOWN')
    def test_synthetic_normalizer_rip_and_traps(self):
        # Test mapping of captured records, NOT actual TTP execution.
        cfg='router rip\n version 2\nsnmp-server enable traps snmp authentication linkup linkdown coldstart\n'
        nodes=inventory(cfg);records={}
        for n,rule,values in [(1,'catalogue_rip',{'declared':True}),(2,'catalogue_rip_version',{'version':2}),(3,'services_snmp_traps_on_typed',{'enabled':True,'trap_types':'authentication linkup linkdown coldstart'})]:
            node=nodes[n];records[n]=dict(rule=rule,values=values,source_line=n,root_line=node.root,family=node.family,context_lines=[x.line for x in ancestors(node,nodes)])
        result=normalize_captures(dict(nodes=nodes,records=records,official={})).model_dump(mode='json')
        self.assertEqual(result['routing']['rip'][0]['version'],2);self.assertIs(result['system']['snmp']['snmp_traps_enabled'],True)
    def test_tty_aaa(self):
        d=canonical();d['system']['aaa'].update(enabled=True,authentication_method_lists=[dict(name='default',service='login',methods=[dict(method='local')])]);d['system']['management']['lines']=[dict(name='tty 0',authentication=dict(method='aaa',method_list='default'))]
        rows={r['cis_id']:r for r in run(d,partial_config=False,declare_complete=True)['controls']};self.assertEqual(rows['1.1.5']['conditional_status'],'PASS')
    def test_vty_acl_attachment_positive(self):
        d=canonical();d['system']['management']['lines']=[dict(name='vty 0 4',access_list='A')];d['security']['acls']=[dict(name='A',family='ipv4',entries=[dict(action='permit',source=dict(kind='host',address='192.0.2.1'))])]
        rows={r['cis_id']:r for r in run(d,partial_config=False,declare_complete=True)['controls']};self.assertEqual(rows['1.2.5']['conditional_status'],'PASS');self.assertEqual(rows['1.2.4']['conditional_status'],'UNKNOWN')
    def test_synthetic_removals_clear_previous_binding(self):
        cfg='router rip\n version 2\n no version\nsnmp-server enable traps snmp authentication linkup linkdown coldstart\nno snmp-server enable traps snmp linkup\n'
        nodes=inventory(cfg);records={}
        for n,rule,values in [(1,'catalogue_rip',{'declared':True}),(2,'catalogue_rip_version',{'version':2}),(3,'catalogue_rip_version_removed',{'removed':True}),(4,'services_snmp_traps_on_typed',{'enabled':True,'trap_types':'authentication linkup linkdown coldstart'}),(5,'services_snmp_traps_off_typed',{'enabled':False,'trap_types':'linkup'})]:
            node=nodes[n];records[n]=dict(rule=rule,values=values,source_line=n,root_line=node.root,family=node.family,context_lines=[x.line for x in ancestors(node,nodes)])
        result=normalize_captures(dict(nodes=nodes,records=records,official={})).model_dump(mode='json');self.assertIsNone(result['routing']['rip'][0]['version']);self.assertIsNone(result['system']['snmp']['snmp_traps_enabled'])
    @unittest.skipUnless(importlib.util.find_spec('ttp') and importlib.util.find_spec('ttp_templates'),'TTP dependencies unavailable')
    def test_real_cfg_r12(self):
        from cli import normalize
        d=normalize((ROOT/'phase5_validation/corpus/new/R12-ROUTING-AUTH.cfg').read_text());self.assertEqual(d['routing']['rip'][0]['version'],2)
        r={x['cis_id']:x for x in run(d,partial_config=False,declare_complete=True)['controls']}
        for cid in EIDS+RIDS:
            with self.subTest(cid=cid):self.assertEqual(r[cid]['conditional_status'],'PASS')
    @unittest.skipUnless(importlib.util.find_spec('ttp') and importlib.util.find_spec('ttp_templates'),'TTP dependencies unavailable')
    def test_real_cfg_notifications(self):
        from cli import normalize
        for name in ('R11-SUPPLEMENT','R13-SNMPV3'):
            with self.subTest(case=name):
                d=normalize((ROOT/f'phase5_validation/corpus/new/{name}.cfg').read_text());self.assertIs(d['system']['snmp']['snmp_traps_enabled'],True)
                r={x['cis_id']:x for x in run(d,partial_config=False,declare_complete=True)['controls']};self.assertEqual(r['1.5.8']['conditional_status'],'PASS')
