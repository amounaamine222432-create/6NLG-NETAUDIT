import json, unittest, hashlib, tempfile
from pathlib import Path
from audit_cli import main
from webapp_cis90_final.core import build_reports
from cisco_defaults.integration_contract import prepare_snapshot
ROOT=Path(__file__).resolve().parent
class CoreTests(unittest.TestCase):
    def test_cli_byte_parity(self):
        path=ROOT/'phase5_validation/corpus/ir/IR04-DIAGNOSTIC.json'; raw=path.read_bytes(); ir=prepare_snapshot(json.loads(raw)); reports,exports,manifest=build_reports(ir,raw,'both',True,True)
        with tempfile.TemporaryDirectory() as td:
            dst=Path(td)/'audit'; main(['--ir',str(path),'--mode','both','--declare-complete','--assume-ios15-defaults','--out',str(dst)])
            for name,text in exports.items():
                if name!='manifest.json':self.assertEqual(text.encode(),(dst/name).read_bytes(),name)
            for name,digest in manifest['files'].items():self.assertEqual(digest,hashlib.sha256(exports[name].encode()).hexdigest())
    def test_strict_no_changes(self):
        path=ROOT/'phase5_validation/corpus/ir/IR04-DIAGNOSTIC.json'; raw=path.read_bytes(); reports,_,_=build_reports(prepare_snapshot(json.loads(raw)),raw,'partial',False,False)
        self.assertEqual(reports['partial']['counts'],reports['partial']['conditional_counts']);self.assertEqual(reports['partial']['conditional_changes'],0)
if __name__=='__main__':unittest.main()
