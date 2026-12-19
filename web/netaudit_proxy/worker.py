#!/usr/bin/env python3
"""Run one actual V3 -> V5 -> Final V3 chain in an isolated Python process.
No native proxy execution or network access is required by this static worker.
"""
from pathlib import Path
import os,sys,json,copy,time,importlib.util,collections,re,hashlib,argparse

ENGINE=Path(__file__).resolve().parents[1]/'proxy_engine'
STATUSES=('PASS','FAIL','UNKNOWN','N/A','MANUAL')

def redact(value):
    # Best-effort display/export masking, never used by the evaluator.
    if isinstance(value,dict):
        out={k:redact(v) for k,v in value.items()}
        args=value.get('args');name=value.get('name','')
        if isinstance(args,list) and all(isinstance(a,str) for a in args):
            sensitive={'authorization','proxy-authorization','cookie','set-cookie','x-api-key','x-auth-token','x-access-token'}
            if name in {'proxy_set_header','add_header','fastcgi_param','uwsgi_param','scgi_param'} and args and args[0].lower().replace('http_','').replace('_','-') in sensitive:
                out['args']=[args[0]]+['[MASQUE]']*(len(args)-1)
            elif name=='set' and args and re.search(r'(?i)password|secret|token|api.?key|credential',args[0]):
                out['args']=[args[0]]+['[MASQUE]']*(len(args)-1)
            elif name=='cache_peer':
                out['args']=[re.sub(r'(?i)^login=.*','login=[MASQUE]',a) for a in out['args']]
        return out
    if isinstance(value,list):return [redact(x) for x in value]
    if isinstance(value,str):
        value=re.sub(r'(?i)([a-z][a-z0-9+.-]*://)[^\s/@]+:[^\s/@]+@',r'\1[MASQUE]@',value)
        return re.sub(r'(?i)(\b(?:Basic|Bearer)\s+)[A-Za-z0-9_+./=-]{8,}',r'\1[MASQUE]',value)
    return value

def load_engine():
    os.chdir(ENGINE)
    spec=importlib.util.spec_from_file_location('proxy_final_v3',ENGINE/'6NLG_PROXY_AUDIT_FINAL_V3.py')
    eng=importlib.util.module_from_spec(spec);spec.loader.exec_module(eng)
    eng.base.POL=eng.POL
    eng.CRYPTO_EXEC=False
    return eng

def analyze(root,main,vendor,scope,profile):
    if vendor not in ('squid','nginx') or scope not in ('partial','complete') or profile not in ('actual','lab'):raise ValueError('Options invalides.')
    root=Path(root).resolve();main=Path(main).resolve()
    if not main.is_relative_to(root) or not main.is_file():raise ValueError('Fichier principal invalide.')
    eng=load_engine();from parse_normalize_proxy_v3 import process,flatten
    stages={};t=time.perf_counter()
    kind='synthetic' if profile=='lab' else 'uploaded'
    ast,raw=process(main,vendor,root,kind)
    ds=raw['directives'];names={d['name'] for d in ds}
    if not ds:raise ValueError('Aucune directive détectée.')
    if vendor=='squid':
        shape=bool(names & {'http_access','acl','http_port','https_port','cache_peer','auth_param'})
        complete_shape='http_access' in names
    else:
        shape=bool(names & {'http','server','location','listen','proxy_pass','upstream','events','server_tokens','include'})
        complete_shape=any(n['name']=='http' and n['children'] is not None for n in ast) and any(d['name']=='server' and d['is_block'] and any(x.startswith('http ') for x in d['context']) for d in ds)
    if not shape:raise ValueError('Le fichier ne ressemble pas à une configuration de la technologie choisie.')
    raw['context_complete']=bool(scope=='complete' and complete_shape and not raw['issues'] and not raw['reference_dependencies'])
    raw['completeness_declared']=scope=='complete';raw['completeness_verified']=False
    if scope=='complete' and not complete_shape:raw['issues'].append('Périmètre complet non établi : structure de service absente.')
    raw['native_validation']='NOT_RUN'
    stages['parsing']={'status':'DONE','ms':round((time.perf_counter()-t)*1000,2),'directives':len(ds),'files':len(set(raw['files'])),'includes':len(raw['includes']),'unresolved':sum(not i.get('resolved') or bool(i.get('error')) for i in raw['includes']),'issues':len(raw['issues'])}
    t=time.perf_counter();ir=eng.enrich(copy.deepcopy(raw));effective=eng.compatibility_ir(ir)
    preserved=list(flatten(ast))==raw['directives']==ir['directives']
    if not preserved:raise RuntimeError('Perte de directives dans la chaîne.')
    stages['normalization']={'status':'DONE','ms':round((time.perf_counter()-t)*1000,2),'directives':len(ir['directives']),'preserved':preserved,'groups':len(ir['groups']),'unclassified':len(effective.get('classification_diagnostics',[]))}
    t=time.perf_counter();rows=eng.audit(ir);expected=20 if vendor=='squid' else 46
    if len(rows)!=expected or len({r['id'] for r in rows})!=expected or any(r['status'] not in STATUSES for r in rows):raise RuntimeError('Catalogue ou verdict incompatible.')
    counts={k:sum(r['status']==k for r in rows) for k in STATUSES}
    stages['audit']={'status':'DONE','ms':round((time.perf_counter()-t)*1000,2),'controls':len(rows),'static_subchecks':sum(r['implementation']=='STATIC_SUBCHECK' for r in rows),'manual':counts['MANUAL']}
    meta={'vendor':vendor,'engine':'Final V3','parser':'V3','normalizer':'V5','scope_declared':scope,'context_usable_for_static_audit':eng.complete(effective),'completeness_verified':False,'profile':profile,'entry':main.relative_to(root).as_posix(),'native_validation':'NOT_RUN','runtime_validation':'NOT_RUN','full_cis_compliance':'NOT_ASSESSED' if vendor=='nginx' else 'NOT_APPLICABLE_TO_INTERNAL_REFERENCE','policy_name':eng.POL['name'],'note':'PASS/FAIL évaluent des sous-contrôles statiques. Politique de laboratoire à adapter; aucun contrôle du déploiement réel. Les résultats peuvent contenir des données sensibles.'}
    return redact({'meta':meta,'stages':stages,'parsing':{'ast':ast,'ir_v3':raw},'ir':ir,'classification_diagnostics_effective':effective.get('classification_diagnostics',[]),'audit':{'counts':counts,'results':rows},'policy':eng.POL})

def main():
    p=argparse.ArgumentParser();p.add_argument('--root',required=True);p.add_argument('--entry',required=True);p.add_argument('--vendor',required=True);p.add_argument('--scope',required=True);p.add_argument('--profile',required=True);p.add_argument('--out',required=True);a=p.parse_args()
    # Limit expanded AST and expensive abstract partitions for untrusted local uploads.
    try:
        import resource
        resource.setrlimit(resource.RLIMIT_CPU,(20,22));resource.setrlimit(resource.RLIMIT_AS,(768*1024*1024,768*1024*1024));resource.setrlimit(resource.RLIMIT_FSIZE,(40*1024*1024,40*1024*1024))
    except (ImportError,OSError,ValueError):pass
    try:
        report=analyze(a.root,a.entry,a.vendor,a.scope,a.profile)
        Path(a.out).write_text(json.dumps(report,ensure_ascii=False,separators=(',',':')),encoding='utf-8')
    except (ValueError,UnicodeError) as e:
        # Return a bounded validation message; do not echo raw config tokens.
        msg=str(e)
        allowed=('Aucune directive','Le fichier ne ressemble','Options invalides','Fichier principal invalide')
        print(json.dumps({'error':msg if msg.startswith(allowed) else 'Syntaxe structurelle ou include invalide.'}));return 2
    except Exception:
        print(json.dumps({'error':'Erreur interne du pipeline ou limite de calcul atteinte.'}));return 3
    return 0
if __name__=='__main__':sys.exit(main())
