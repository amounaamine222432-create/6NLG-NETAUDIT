"""Audit documentaire dynamique pour toute configuration Cisco IOS."""
import argparse,hashlib,json,csv,html
from pathlib import Path
from .dynamic import plan,document,apply,requirements_html
from audit_cli import dump,cell

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--config',type=Path,required=True);g=p.add_mutually_exclusive_group(required=True);g.add_argument('--partial',action='store_true');g.add_argument('--complete',action='store_true');p.add_argument('--defaults',action='store_true');p.add_argument('--document',type=Path);p.add_argument('--out',type=Path,required=True);a=p.parse_args()
    if a.defaults and not a.complete:p.error('Defaults exige --complete')
    if a.out.exists():p.error('Répertoire de sortie déjà existant')
    from cli import normalize
    from campagne_phase3 import load,csvout
    raw=a.config.read_bytes();h=hashlib.sha256(raw).hexdigest();ir=normalize(raw.decode('utf-8-sig'));q=plan(ir,h,a.complete,a.defaults);r=apply(ir,h,a.complete,a.defaults,load(a.document)) if a.document else None
    a.out.mkdir(parents=True);dump(a.out/'document.json',document(q));dump(a.out/'requirements.json',q);(a.out/'requirements.html').write_text(requirements_html(q),encoding='utf8')
    if r:
        dump(a.out/'review.json',r);csvout(a.out/'comparison.csv',r['controls']);dump(a.out/'remaining_requests.json',r['remaining_requests']);print(json.dumps({k:r[k] for k in ('strict_counts','before_counts','after_counts','resolved','new_unknown')},ensure_ascii=False,indent=2))
    else:print(f"{q['unknown']} UNKNOWN conditionnels; {len(q['questions'])} demandes documentaires.")
if __name__=='__main__':main()
