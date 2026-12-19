"""Single-template extension; no imports of Huawei parser in Cisco process."""
import hashlib,json,os,re,secrets,shutil,subprocess,tempfile,time
from pathlib import Path
from io import BytesIO
from html import escape
from flask import Blueprint,request,session,jsonify,abort,send_file,url_for
from jinja2 import ChoiceLoader,FileSystemLoader
from werkzeug.utils import secure_filename
MAX=1024*1024
TTL=1800

def read(p):return json.loads(p.read_text(encoding='utf-8'))
def digest(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def vendor_valid(raw):
    try: text=raw.decode('utf-8-sig')
    except UnicodeError:return False
    return bool(raw and b'\0' not in raw and re.search(r'(?im)^\s*(sysname\s+|user-interface\s+|stelnet\s+server\s+|#\s*!?Software Version)',text) and not re.search(r'(?im)^\s*(hostname\s+|router\s+(bgp|ospf|rip)\b|line\s+vty\b)',text))
def run(root,python,script,args):
    env=os.environ.copy();env.pop('PYTHONHOME',None);env['PYTHONPATH']=str(root)
    subprocess.run([str(python),str(root/script),*map(str,args)],cwd=root,env=env,check=True,timeout=120,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)

def install(app,root,python,storage):
    root=Path(root).resolve();python=Path(python).absolute();storage=Path(storage).resolve();storage.mkdir(mode=0o700,parents=True,exist_ok=True)
    app.jinja_loader=ChoiceLoader([FileSystemLoader(str(Path(__file__).parent/'templates')),app.jinja_loader])
    bp=Blueprint('multi',__name__,url_prefix='/api/multivendor',static_folder='static')
    def check():
        if not session.get('csrf') or not secrets.compare_digest(session['csrf'],request.headers.get('X-CSRF-Token','')):abort(403)
    def cleanup():
        for p in storage.iterdir():
            if p.is_dir() and re.fullmatch('[a-f0-9]{32}',p.name) and time.time()-p.stat().st_mtime>TTL:shutil.rmtree(p)
    def job(j):
        cleanup()
        if not re.fullmatch('[a-f0-9]{32}',j) or session.get('multi_job')!=j or not (storage/j).is_dir():abort(404)
        d=storage/j;os.utime(d,None);return d
    def folder(d):
        sha=digest(d/'source.cfg');p=d/'normalized'/sha
        if read(d/'normalized/summary.json')['source_sha256']!=sha:raise ValueError('source mismatch')
        return p
    def links(j,d):
        return {k:url_for('multi.download',j=j,kind=k) for k,p in paths(d).items() if p.is_file()}|{'report_html':url_for('multi.download',j=j,kind='report_html')}
    def paths(d):
        f=folder(d);return {'ir':f/'normalized.json','parsing':d/'parsing.json','audit':d/'audit/before.json','requests':d/'audit/requests.json','submission':d/'audit/submission.example.json','after':d/'review/after.json','comparison':d/'review/comparison.json','policy':d/'audit/policy.json','merged_policy':d/'review/merged_policy.json'}
    def data(j,d):
        p=paths(d);meta=read(d/'meta.json');return dict(ok=True,identifier=j,meta=meta,ir=read(p['ir']),parsing=read(p['parsing']),audit=read(p['audit']) if p['audit'].exists() else None,requests=read(p['requests']) if p['requests'].exists() else None,after=read(p['after']) if p['after'].exists() else None,comparison=read(p['comparison']) if p['comparison'].exists() else None,downloads=links(j,d))
    def cli(d,mode,out,extra=()):
        run(root,python,'run_huawei_web_v5.py',[mode,'--source',d/'source.cfg','--normalized',folder(d),'--security',d/'normalized/security.json','--out',out,*extra])
    @bp.post('/normalize')
    def normalize():
        check();cleanup();f=request.files.get('file');raw=f.stream.read(MAX+1) if f else b'';name=secure_filename(f.filename or '') if f else '';scope=request.form.get('scope')
        if len(raw)>MAX or Path(name).suffix.lower() not in ('.cfg','.txt') or scope not in ('partial','complete') or not vendor_valid(raw):return jsonify(ok=False,error='Configuration Huawei non identifiée, mixte, invalide ou portée absente.'),422
        j=secrets.token_hex(16);d=storage/j;d.mkdir(mode=0o700)
        try:
            (d/'source.cfg').write_bytes(raw);run(root,python,'huawei_a7_normalize.py',['--source',d/'source.cfg','--out',d/'normalized'])
            f=folder(d);tr=read(f/'trace.json');p=read(d/'normalized/parsing_summary.json');p['records']=[{k:r.get(k) for k in ('line','family','rule','status')} for r in tr['records']];(d/'parsing.json').write_text(json.dumps(p));(d/'meta.json').write_text(json.dumps({'filename':name,'source_sha256':digest(d/'source.cfg'),'scope_declared':scope,'completeness_verified':False}));result=data(j,d)
        except Exception:
            shutil.rmtree(d,ignore_errors=True);return jsonify(ok=False,error='Normalisation Huawei impossible.'),422
        previous=session.get('multi_job');session['multi_job']=j
        if previous and re.fullmatch('[a-f0-9]{32}',previous):shutil.rmtree(storage/previous,ignore_errors=True)
        return jsonify(result)
    @bp.post('/jobs/<j>/audit')
    def audit(j):
        check();d=job(j)
        if (d/'audit').exists():return jsonify(data(j,d))
        profile=request.form.get('profile','none'); f=request.files.get('policy'); raw=f.stream.read(MAX+1) if f else b''
        if profile not in ('none','lab','custom') or (profile=='custom' and (not raw or len(raw)>MAX)) or (profile!='custom' and raw):return jsonify(ok=False,error='Politique invalide.'),422
        try:
            extra=['--profile',profile]
            if profile=='custom':
                if not isinstance(json.loads(raw),dict):raise ValueError('invalid policy')
                (d/'input_policy.json').write_bytes(raw);extra+=['--policy',d/'input_policy.json']
            cli(d,'plan',d/'audit',extra)
            meta=read(d/'meta.json');meta.update(policy_mode=profile,engine='Huawei V5 candidate');(d/'meta.json').write_text(json.dumps(meta))
            return jsonify(data(j,d))
        except Exception:shutil.rmtree(d/'audit',ignore_errors=True);return jsonify(ok=False,error='Audit Huawei V5 impossible : vérifier la politique et les modules installés.'),422
        finally:(d/'input_policy.json').unlink(missing_ok=True)
    @bp.post('/jobs/<j>/review')
    def review(j):
        check();d=job(j)
        if not (d/'audit/before.json').exists() or (d/'review').exists():abort(409)
        f=request.files.get('file');raw=f.stream.read(MAX+1) if f else b''
        if not raw or len(raw)>MAX:return jsonify(ok=False,error='Réponse JSON invalide.'),422
        try:
            sub=json.loads(raw);expected=read(d/'audit/submission.example.json')
            if not isinstance(sub,dict) or any(sub.get(k)!=expected[k] for k in ('source_sha256','baseline_sha256','policy_sha256')):raise ValueError('binding')
            path=d/'submission.json';path.write_bytes(raw);cli(d,'apply',d/'review',['--submission',path,'--policy',d/'audit/policy.json','--expected',d/'audit/before.json']);return jsonify(data(j,d))
        except Exception:shutil.rmtree(d/'review',ignore_errors=True);return jsonify(ok=False,error='Complément refusé par A6 : vérifier identité, attestation et politique.'),422
        finally:(d/'submission.json').unlink(missing_ok=True)
    @bp.get('/jobs/<j>/download/<kind>')
    def download(j,kind):
        d=job(j);p=paths(d)
        if kind=='report_html':
            r=data(j,d);parts=[('Identité',r['meta']),('Parsing',r['parsing']),('IR',r['ir']),('Audit initial',r['audit']),('Audit après complément',r['after']),('Comparaison',r['comparison']),('Demandes de preuves',r['requests']),('Politique initiale',read(p['policy']) if p['policy'].exists() else None),('Politique enrichie',read(p['merged_policy']) if p['merged_policy'].exists() else None)];body=''.join('<h2>'+escape(title)+'</h2><pre>'+escape(json.dumps(value,ensure_ascii=False,indent=2))+'</pre>' for title,value in parts if value is not None);html='<!doctype html><meta charset="utf-8"><title>NetAudit Huawei61</title><h1>NetAudit — Huawei VRP</h1><p>Référentiel local provisoire. Complétude non vérifiée. Impression PDF via navigateur.</p>'+body;return send_file(BytesIO(html.encode()),mimetype='text/html',as_attachment=True,download_name='netaudit_huawei.html')
        if kind not in p or not p[kind].is_file():abort(404)
        return send_file(p[kind],mimetype='application/json',as_attachment=True,download_name=kind+'.json',max_age=0)
    app.register_blueprint(bp);return app
