#!/usr/bin/env python3
"""Phase 3: generate documents from actual CFG + conditional audit; import and compare."""
import argparse,csv,hashlib,html,json,re
from pathlib import Path
from collections import Counter
from admin_review.dynamic import plan,plan_from_report,document,apply,requirements_html
from audit_cli import dump,cell
CASES=[('R00-DIAGNOSTIC','R-6NLG-DEFAULTS.cfg',True),('R01-SECURE','configs_test_interface/R01-SECURE.cfg',False),('R02-INSECURE','configs_test_interface/R02-INSECURE.cfg',False),('R03-DEFAULTS','configs_test_interface/R03-DEFAULTS.cfg',True),('R12-ROUTING-AUTH','configs_test_interface/R12-ROUTING-AUTH.cfg',False)]
V=('PASS','FAIL','UNKNOWN','NOT_APPLICABLE')
def sha(b):return hashlib.sha256(b).hexdigest()
def load(p):
    def unique(items):
        d={}
        for k,v in items:
            if k in d:raise ValueError('Champ dupliqué: '+k)
            d[k]=v
        return d
    return json.loads(p.read_text(encoding='utf-8-sig'),object_pairs_hook=unique)
def csvout(p,rows):
    with p.open('w',encoding='utf-8-sig',newline='') as f:
        w=csv.DictWriter(f,fieldnames=list(rows[0]));w.writeheader();w.writerows({k:cell(v) for k,v in x.items()} for x in rows)
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--out',type=Path,required=True);p.add_argument('--documents',type=Path,help='Dossier des documents administrateur nommés Rxx-....json');p.add_argument('--reference',type=Path,help='Dossier audits de la campagne strict/conditionnel; contrôle de parité');p.add_argument('--reference-only',action='store_true',help='Générer les documents depuis les rapports archivés vérifiés, sans exécuter le parser');a=p.parse_args()
    if a.reference_only and (not a.reference or a.documents):p.error('reference-only exige --reference et interdit --documents')
    if a.out.exists():p.error('Choisir un dossier de sortie inédit')
    a.out.mkdir(parents=True);docs=a.out/'documents';docs.mkdir();req=a.out/'requirements';req.mkdir();summary=[];details=[]
    for name,cfg,defaults in CASES:
        raw=Path(cfg).read_bytes();h=sha(raw);ref=None
        if a.reference:
            d=a.reference/name;m=load(d/'manifest.json');ref=load(d/'complete.json')
            if m['input_sha256']!=h or m['input_kind']!='cfg' or len(m['files'])!=6 or not all(sha((d/k).read_bytes())==v for k,v in m['files'].items()):raise ValueError(name+' référence incompatible')
        if a.reference_only:
            host=re.search(r'^hostname\s+(\S+)',raw.decode('utf-8-sig'),re.M)
            if ref['partial_config'] or not ref['completeness_declared'] or ref['ios15_defaults_assumed']!=defaults:raise ValueError(name+' options incompatibles')
            q=plan_from_report(ref,h,host[1] if host else None);r=None
        else:
            from cli import normalize
            from admin_review.core import baseline
            ir=normalize(raw.decode('utf-8-sig'));native=baseline(ir,True,defaults)
            if ref is not None and native!=ref:raise ValueError(name+' écart avec audit natif archivé')
            q=plan(ir,h,True,defaults,native);r=None
            if a.documents:
                r=apply(ir,h,True,defaults,load(a.documents/(name+'.json')))
                dump(a.out/(name+'_review.json'),r)
                for x in r['controls']:details.append(dict(configuration=name,**x))
        dump(docs/(name+'.json'),document(q));dump(req/(name+'.json'),q);(req/(name+'.html')).write_text(requirements_html(q),encoding='utf8')
        s={'configuration':name,'unknown_conditionnel':q['unknown'],'demandes':len(q['questions']),'unknown_enrichi':r['after_counts']['UNKNOWN'] if r else None,'resolus':r['resolved'] if r else None,'nouveaux_unknown':r['new_unknown'] if r else None}
        if r:
            for v in V:s['strict_'+v]=r['strict_counts'][v];s['conditionnel_'+v]=r['before_counts'][v];s['enrichi_'+v]=r['after_counts'][v]
        summary.append(s);print(name,s)
    csvout(a.out/'synthese.csv',summary)
    if details:csvout(a.out/'comparaison_435_regles.csv',details)
    dump(a.out/'bilan.json',{'mode':'reference_only' if a.reference_only else 'enriched' if a.documents else 'prepare','summary':summary,'limitations':['Déclarations non authentifiées; preuves à vérifier.','Les notes ne modifient pas les verdicts.','Aucune modification du routeur ou du moteur CIS.']})
    e=lambda x:html.escape(str(x));cols=list(summary[0]);table='<table><tr>'+''.join('<th>'+e(c)+'</th>' for c in cols)+'</tr>'+''.join('<tr>'+''.join('<td>'+e(x[c] if x[c] is not None else 'Non évalué')+'</td>' for c in cols)+'</tr>' for x in summary)+'</table>'
    (a.out/'rapport_global.html').write_text('<!doctype html><meta charset="utf-8"><style>body{font:15px system-ui;margin:2em;color:#163c60}table{border-collapse:collapse}td,th{padding:8px;border:1px solid #ccc}</style><h1>6NLG — Phase 3</h1><p>'+('Préparation depuis les rapports archivés; aucune nouvelle exécution.' if a.reference_only else 'Évaluation enrichie; déclarations non authentifiées.' if a.documents else 'Préparation dynamique; audit enrichi non exécuté.')+'</p>'+table,encoding='utf8')
if __name__=='__main__':main()
