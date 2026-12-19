"""Optional NTC TextFSM adapter; outputs raw records, not qualified evidence."""
import argparse,json,hashlib
from pathlib import Path
p=argparse.ArgumentParser();p.add_argument('template',choices=sorted(x.stem for x in (Path(__file__).parent/'templates').glob('*.textfsm')));p.add_argument('capture',type=Path);p.add_argument('--out',type=Path,required=True);a=p.parse_args()
try:import textfsm
except ImportError:raise SystemExit('Installer textfsm dans un environnement de test: python -m pip install textfsm')
path=Path(__file__).parent/'templates'/f'{a.template}.textfsm'
with path.open() as f:parser=textfsm.TextFSM(f)
raw=a.capture.read_bytes();rows=parser.ParseText(raw.decode('utf-8-sig'));a.out.write_text(json.dumps({'template':a.template,'source_sha256':hashlib.sha256(raw).hexdigest(),'records':[dict(zip(parser.header,r)) for r in rows],'completeness':'NOT_ATTESTED','qualified':False},indent=2))
