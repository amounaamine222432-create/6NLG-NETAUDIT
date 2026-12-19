"""Revue documentaire hors interface, sans modification du moteur. Python CLI."""
import argparse, hashlib, json
from pathlib import Path
from admin_review.dynamic import plan, document, apply
from cisco_defaults.integration_contract import prepare_snapshot

def load(path):
    return json.loads(path.read_text(encoding='utf-8-sig'))

def save(path, data):
    with path.open('x', encoding='utf8') as f:
        json.dump(data,f,ensure_ascii=False,indent=2)

def synthetic(p):
    expected={'1.1.5','1.2.4','1.2.8','1.5.1','1.5.6','1.5.10','2.1.1.1.3','2.4.2','2.4.4','3.1.4'}
    if {x['cis_id'] for x in p['unknown_controls']}!=expected or p['hostname']!='R-FUSION-LAB':
        raise ValueError('Simulation réservée au scénario R-FUSION-LAB à 10 UNKNOWN')
    d=document(p)
    d.update(reviewer='LAB SYNTHETIQUE',evidence_reference='SIMULATION NON REELLE',scope={'tty':False,'snmp_required':True,'snmp_users':True,'aaa_remote':True,'tftp':False,'urpf':False},approved_exceptions=['1.1.5','1.2.8','1.5.1','2.4.4','3.1.4'])
    d['measurements']={'rsa_bits':dict(value=2048,coverage=True,reference='LAB SIMULATION',observation='Hypothèse fictive : clé SSH RSA effectivement utilisée de 2048 bits')}
    observations={'1.2.4':(True,'Politique fictive : seul 192.0.2.0/24 est autorisé pour VTY; ACL vérifiée'), '1.5.6':(True,'Politique fictive : seul 192.0.2.0/24 est autorisé pour SNMP; ACL vérifiée'), '1.5.10':(True,'Inventaire fictif complet : tous les utilisateurs SNMPv3 utilisent AES128'), '2.4.2':(False,'Revue fictive : AAA distant requis et interface source non définie')}
    d['reviewed_checks']={k:dict(criterion_satisfied=v,applicable=True,coverage=True,reference='LAB SIMULATION',observation=o) for k,(v,o) in observations.items()}
    return d

def main():
    a=argparse.ArgumentParser(description=__doc__)
    a.add_argument('--ir',type=Path,required=True,help='Export IR canonique corrigé de la configuration fusionnée')
    a.add_argument('--config',type=Path,required=True,help='CFG fusionné correspondant exactement à cet IR')
    a.add_argument('--out',type=Path,required=True)
    a.add_argument('--partial',action='store_true')
    g=a.add_mutually_exclusive_group();g.add_argument('--simulate',action='store_true');g.add_argument('--document',type=Path)
    x=a.parse_args();ir=prepare_snapshot(load(x.ir));h=hashlib.sha256(x.config.read_bytes()).hexdigest();complete=not x.partial
    p=plan(ir,h,complete,False)
    d=synthetic(p) if x.simulate else load(x.document) if x.document else document(p)
    # Input pairing is a user declaration, not a verified parse of CFG.
    if not x.simulate and (d.get('reviewer')=='LAB SYNTHETIQUE' or d.get('evidence_reference')=='SIMULATION NON REELLE'):
        a.error('Document synthétique interdit en revue réelle')
    r=apply(ir,h,complete,False,d) if x.simulate or x.document else None
    x.out.mkdir(parents=True,exist_ok=False)
    save(x.out/'requirements.json',p);save(x.out/('synthetic_document.json' if x.simulate else 'document.json'),d)
    if r is not None:
        r['simulation']=x.simulate;r['cfg_ir_pairing_verified']=False
        save(x.out/'review.json',r)
        print('SIMULATION NON REELLE' if x.simulate else 'REVUE DECLARATIVE NON AUTHENTIFIEE')
        for k in ('before_counts','after_counts','resolved','new_unknown','remaining_unknown'):print(k,r[k])
        for row in r['controls']:
            if row['before']=='UNKNOWN':print(row['cis_id'],row['before'],'->',row['after'],row['origin'])
    else:print('Modèle vierge :',p['unknown'],'UNKNOWN ; aucune preuve ajoutée')
if __name__=='__main__':main()
