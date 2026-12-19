import json,sys,tempfile,types,unittest
from pathlib import Path
from unittest.mock import patch
from config_merger.cli import main
class ScopeCLI(unittest.TestCase):
    def test_complete_only_after_merge(self):
        calls=[]
        def fake_audit(args):
            calls.append(args[:]); out=Path(args[args.index('--out')+1]);out.mkdir()
            for mode in ('partial','complete'):
                (out/(mode+'.json')).write_text(json.dumps({'controls':[{'cis_id':'x','status':'UNKNOWN','conditional_status':'UNKNOWN'}],'conditional_counts':{'UNKNOWN':1}}))
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);initial=root/'a.cfg';extra=root/'b.cfg';out=root/'output';initial.write_text('hostname R\n');extra.write_text('logging on\n')
            with patch.dict(sys.modules,{'cli':types.SimpleNamespace(normalize=lambda x:{}),'audit_cli':types.SimpleNamespace(main=fake_audit)}):
                self.assertEqual(main(['--initial',str(initial),'--supplementary',str(extra),'--same-snapshot','--audit','--declare-complete','--defaults','--out',str(out)]),0)
            self.assertNotIn('--declare-complete',calls[0]);self.assertNotIn('--assume-ios15-defaults',calls[0]);self.assertIn('--declare-complete',calls[1]);self.assertIn('--assume-ios15-defaults',calls[1]);report=json.loads((out/'comparison.json').read_text());self.assertEqual(report['before_mode'],'partial');self.assertEqual(report['after_mode'],'complete')
if __name__=='__main__':unittest.main()
