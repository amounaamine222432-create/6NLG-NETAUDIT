import argparse
from pathlib import Path
ROOT=Path(__file__).resolve().parent
p=argparse.ArgumentParser();p.add_argument('--out',type=Path,required=True);out=p.parse_args().out
files=sorted(x for x in (ROOT/'results_mv06d').rglob('*') if x.suffix in ('.json','.csv'))
for x in files:
    assert x.read_bytes()==(out/x.relative_to(ROOT/'results_mv06d')).read_bytes(),str(x)
print(f'MV06D artifacts byte-identical: {len(files)}/{len(files)}')
