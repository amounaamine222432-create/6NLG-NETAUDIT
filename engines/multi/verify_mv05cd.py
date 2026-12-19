"""Byte comparison with frozen AB and CD package references."""
import argparse
from pathlib import Path
ROOT=Path(__file__).resolve().parent
def main():
    p=argparse.ArgumentParser();p.add_argument('--out',type=Path,required=True);a=p.parse_args()
    ab=ROOT/'results_mv05ab';cd=ROOT/'results_mv05cd'
    count=0
    for x in sorted(ab.glob('*/*.json')):
        dest=a.out/x.parent.name/('lab_ab.json' if x.name=='lab.json' else x.name)
        assert x.read_bytes()==dest.read_bytes(),str(dest)
        count+=1
    assert count==16
    print(f'AB historical artifacts byte-identical: {count}/16')
    count=0
    for x in sorted(cd.rglob('*')):
        if x.suffix not in ('.json','.csv'):continue
        dest=a.out/x.relative_to(cd)
        assert x.read_bytes()==dest.read_bytes(),str(dest)
        count+=1
    assert count==23
    print(f'CD reproducibility artifacts byte-identical: {count}/23')
if __name__=='__main__':main()
