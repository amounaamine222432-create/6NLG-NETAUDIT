#!/usr/bin/env python3
"""Campagne CIS90 reproductible; Python standard library. Exécuter à la racine du projet."""
import argparse,csv,hashlib,html,json,subprocess,sys,zipfile
from pathlib import Path
from collections import Counter
CASES=[('R00-DIAGNOSTIC','R-6NLG-DEFAULTS.cfg',True),('R01-SECURE','configs_test_interface/R01-SECURE.cfg',False),('R02-INSECURE','configs_test_interface/R02-INSECURE.cfg',False),('R03-DEFAULTS','configs_test_interface/R03-DEFAULTS.cfg',True),('R12-ROUTING-AUTH','configs_test_interface/R12-ROUTING-AUTH.cfg',False)]
V=['PASS','FAIL','UNKNOWN','NOT_APPLICABLE']
EXPECTED=[(10,1,76,0,19,23,30,15),(19,0,68,0,26,14,30,17),(1,26,60,0,1,40,29,17),(1,0,86,0,5,18,47,17),(1,0,86,0,19,13,55,0)]
def sha(b):return hashlib.sha256(b).hexdigest()
def csvout(p,rows):
    with p.open('w',encoding='utf-8-sig',newline='') as f:
        w=csv.DictWriter(f,fieldnames=list(rows[0]));w.writeheader();w.writerows(rows)
def main():
    p=argparse.ArgumentParser();p.add_argument('--out',type=Path,required=True);p.add_argument('--existing',type=Path,help='Analyser des rapports CLI existants sans réexécution');a=p.parse_args();out=a.out.resolve();out.mkdir(parents=True,exist_ok=False)
    root=a.existing.resolve() if a.existing else out/'audits';mode='Analyse de rapports CLI existants' if a.existing else 'Nouvelle exécution CLI des cinq CFG'
    summary=[];details=[];trans=Counter();sources=Counter();errors=[]
    for i,(name,cfg,defaults) in enumerate(CASES):
        d=root/name
        if not a.existing:
            cmd=[sys.executable,'audit_cli.py','--config',cfg,'--mode','both','--declare-complete','--out',str(d)]
            if defaults:cmd+=['--assume-ios15-defaults']
            r=subprocess.run(cmd,capture_output=True,text=True);(out/(name+'.log')).write_text(r.stdout+'\n'+r.stderr,encoding='utf8');r.check_returncode()
        m=json.loads((d/'manifest.json').read_text());s=json.loads((d/'partial.json').read_text());c=json.loads((d/'complete.json').read_text())
        assert len(m['files'])==6 and all(sha((d/f).read_bytes())==h for f,h in m['files'].items()),name+' manifest'
        assert s['snapshot_sha256']==c['snapshot_sha256'] and s['partial_config'] and not c['partial_config'] and c['completeness_declared'] and c['ios15_defaults_assumed']==defaults,name+' scope'
        sm={x['cis_id']:x for x in s['controls']};cm={x['cis_id']:x for x in c['controls']};assert len(sm)==len(cm)==87 and sm.keys()==cm.keys()
        sc=Counter(x['status'] for x in sm.values());cc=Counter(x['conditional_status'] for x in cm.values());assert dict((v,sc[v]) for v in V)==s['counts'] and dict((v,cc[v]) for v in V)==c['conditional_counts']
        matches=tuple(sc[v] for v in V)+tuple(cc[v] for v in V)==EXPECTED[i];changed=0
        for cid,x in sm.items():
            y=cm[cid];before=x['status'];after=y['conditional_status'];assert before in V and after in V;trans[before,after]+=1
            if before!=y['status']:errors.append(f'{name} {cid}: strict différent entre modes')
            if before!=after:
                changed+=1
                if before!='UNKNOWN' or not y['conditional_only'] or not y['assumptions'] or not y['conditional_source']:errors.append(f'{name} {cid}: transition à vérifier')
                sources[str(y['conditional_source'])]+=1
            details.append(dict(configuration=name,cis_id=cid,title=y['title'],strict=before,conditionnel=after,transition=before+' -> '+after,raison_stricte=x['reason'],raison_conditionnelle=y['conditional_reason'],source=y.get('conditional_source') or '',hypotheses=json.dumps(y['assumptions'],ensure_ascii=False),ir_paths=json.dumps(y['ir_paths'],ensure_ascii=False)))
        summary.append(dict(configuration=name,defaults=defaults,**{'strict_'+v:sc[v] for v in V},**{'conditionnel_'+v:cc[v] for v in V},unknown_reduits=sc['UNKNOWN']-cc['UNKNOWN'],reduction_pct=round(100*(sc['UNKNOWN']-cc['UNKNOWN'])/max(1,sc['UNKNOWN']),2),transitions=changed,reference_distribution=matches))
    csvout(out/'synthese.csv',summary);csvout(out/'comparaison_435_regles.csv',details);csvout(out/'unknown_restants.csv',[x for x in details if x['conditionnel']=='UNKNOWN'])
    totals={k:sum(x[k] for x in summary) for k in ['strict_'+v for v in V]+['conditionnel_'+v for v in V]};b=totals['strict_UNKNOWN'];e=totals['conditionnel_UNKNOWN'];reduction=100*(b-e)/b
    result=dict(mode=mode,totals=totals,reduction_pct=reduction,transitions={a+' -> '+b:n for (a,b),n in trans.items()},sources=dict(sources),anomalies=errors,distributions_reference_ok=sum(x['reference_distribution'] for x in summary));(out/'bilan.json').write_text(json.dumps(result,ensure_ascii=False,indent=2),encoding='utf8')
    esc=lambda x:html.escape(str(x));table=lambda rows:'<table><thead><tr>'+''.join('<th>'+esc(k)+'</th>' for k in rows[0])+'</tr></thead><tbody>'+''.join('<tr>'+''.join('<td>'+esc(v)+'</td>' for v in r.values())+'</tr>' for r in rows)+'</tbody></table>'
    h='<!doctype html><html lang="fr"><meta charset="utf-8"><title>6NLG | Campagne comparative</title><style>body{font:15px system-ui;background:#edf3f8;color:#17334a;margin:30px}main{max-width:1400px;margin:auto}header{background:#12384f;color:white;padding:28px;border-radius:15px}section{background:white;padding:20px;margin:18px 0;border-radius:12px;overflow:auto}table{border-collapse:collapse;width:100%;font-size:12px}td,th{border-bottom:1px solid #dbe5ed;padding:9px;text-align:left;vertical-align:top}th{background:#e0eef2} .bar{display:flex;height:22px;background:#eee;margin:7px 0} .bar span{display:block;color:white;text-align:center;font-size:12px}small{color:#526a80}</style><main>'
    h+=f'<header><h1>6NLG — Audit strict vs conditionnel</h1><p>{esc(mode)} | 5 configurations · 435 contrôles comparés · 870 verdicts</p><h2>{b} → {e} UNKNOWN | Réduction {reduction:.2f} %</h2></header><section><h2>Comparaison des distributions</h2>'
    for r in summary:
        h+='<h3>'+esc(r['configuration'])+'</h3>'
        for prefix in ['strict_','conditionnel_']:
            h+=esc(prefix[:-1])+': <div class="bar">'+''.join(f'<span style="width:{r[prefix+v]/87*100:.5f}%;background:{color}">{r[prefix+v] if r[prefix+v]>4 else ""}</span>' for v,color in zip(V,['#168b78','#b93448','#b7791f','#64748b']))+'</div>'
    h+='<p>Vert : PASS · Rouge : FAIL · Orange : UNKNOWN · Gris : N/A</p>'+table(summary)+'</section><section><h2>Transitions réelles</h2>'+table([{'strict':x,'conditionnel':y,'nombre':n} for (x,y),n in sorted(trans.items())])+'<h3>Sources des changements</h3>'+table([{'source':k,'nombre':v} for k,v in sources.items()])+'</section><section><h2>Contrôles de cohérence</h2><p>'+esc(result['distributions_reference_ok'])+'/5 distributions de référence reproduites. Anomalies : '+esc(errors)+'</p><p>Les hypothèses ne constituent pas une preuve indépendante. Les trois règles manuelles sont exclues. Les références ne sont pas un oracle indépendant.</p></section><section><h2>UNKNOWN résiduels</h2>'+table([x for x in details if x['conditionnel']=='UNKNOWN'])+'</section><section><h2>Comparaison détaillée</h2>'+table(details)+'</section></main></html>'
    (out/'rapport_global.html').write_text(h,encoding='utf8');print(json.dumps(result,ensure_ascii=False,indent=2));return int(bool(errors) or result['distributions_reference_ok']!=5)
if __name__=='__main__':raise SystemExit(main())
