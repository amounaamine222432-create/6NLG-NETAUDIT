"""Local-only additive Flask extension. Install in Cisco root."""
import argparse, hashlib, importlib, json, os, re, secrets, subprocess, sys, tempfile
from pathlib import Path
from flask import Flask, Blueprint, abort, request, session, render_template_string, redirect, url_for, send_file
from markupsafe import Markup

MAX=5*1024*1024
PAGE='''<!doctype html><html lang="fr"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>6NLG | NetAudit Huawei</title><style>
*{box-sizing:border-box}body{margin:0;background:#f1f5f9;color:#17304c;font:15px system-ui}header{background:#17365d;color:white;padding:22px 5%;font-size:23px;font-weight:700}main{max-width:1100px;margin:30px auto;padding:0 18px}section{background:white;border:1px solid #dce4ee;border-radius:12px;padding:24px;margin:16px 0}a{color:#1859a8}header a{color:white;font-size:14px;float:right}button{background:#17365d;color:white;padding:10px 18px;border:0;border-radius:6px;cursor:pointer}input,textarea{padding:10px;border:1px solid #bbc9d9;border-radius:5px;max-width:100%}textarea{width:100%;min-height:160px}table{width:100%;border-collapse:collapse}td,th{padding:9px;text-align:left;border-bottom:1px solid #e0e7ef;vertical-align:top}.PASS{color:#137743}.FAIL{color:#b91c1c}.UNKNOWN{color:#946200}.cards{display:flex;gap:12px;flex-wrap:wrap}.cards div{background:#f1f5f9;padding:15px;min-width:115px;border-radius:8px}pre{white-space:pre-wrap;overflow-wrap:anywhere}small{color:#52657b}@media print{form,header a,.download{display:none}body{background:white}section{break-inside:avoid}}</style><header>6NLG | NetAudit <a href="/">Cisco IOS</a></header><main><h1>Huawei VRP</h1><p>Huawei61 V3 — référentiel local provisoire · 51 évaluateurs candidats · 10 bloqués</p>{{ body }}</main></html>'''

def read(p):return json.loads(p.read_text(encoding='utf-8'))
def digest(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def run_worker(root,python,script,args):
    env=os.environ.copy();env.pop('PYTHONPATH',None);env['PYTHONPATH']=str(root);env.pop('PYTHONHOME',None)
    try:
        subprocess.run([str(python),str(root/script),*map(str,args)],cwd=root,env=env,check=True,timeout=120,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    except (subprocess.SubprocessError,OSError):raise RuntimeError('Huawei worker failed') from None

def create_extension(app,root,python,storage):
    root=Path(root).resolve();python=Path(python).absolute();storage=Path(storage).resolve();storage.mkdir(mode=0o700,parents=True,exist_ok=True)
    bp=Blueprint('huawei_a7',__name__,url_prefix='/huawei')
    def page(template,**kw):return render_template_string(PAGE,body=Markup(render_template_string(template,**kw)))
    def token():
        if 'a7_csrf' not in session:session['a7_csrf']=secrets.token_hex(32)
        return session['a7_csrf']
    def check():
        if not secrets.compare_digest(request.form.get('csrf',''),token()):abort(403)
    def job(j):
        if not re.fullmatch('[a-f0-9]{32}',j) or session.get('a7_job')!=j:abort(404)
        d=storage/j
        if not d.is_dir():abort(404)
        return d
    def normalized(d):
        sha=digest(d/'source.cfg');folder=d/'normalized'/sha
        if read(d/'normalized/summary.json')['source_sha256']!=sha:abort(409)
        return folder
    def cli(d,mode,out,extra=()):
        run_worker(root,python,'run_huawei_a6.py',[mode,'--source',d/'source.cfg','--normalized',normalized(d),'--security',d/'normalized/security.json','--out',out,*extra])
    @bp.get('/')
    def index():
        return page('''<section><h2>Phase 1 — Parsing et normalisation</h2><form method="post" action="{{url_for('huawei_a7.upload')}}" enctype="multipart/form-data"><input type="hidden" name="csrf" value="{{csrf}}"><input type="file" name="config" accept=".cfg,.conf,.txt" required> <button>Analyser Huawei</button></form><p><small>Fichier local, maximum 5 Mio. Ne pas importer une configuration Cisco ici.</small></p></section>''',csrf=token())
    @bp.post('/normalize')
    def upload():
        check();f=request.files.get('config');raw=f.stream.read(MAX+1) if f else b''
        if not raw or len(raw)>MAX:abort(400)
        try:txt=raw.decode('utf-8-sig')
        except UnicodeDecodeError:abort(400)
        # Explicit Huawei selection plus reject obvious mixed/Cisco signatures.
        if re.search(r'(?im)^\s*(hostname\s+|router\s+(bgp|ospf|rip)\b|line\s+vty\b)',txt) or not re.search(r'(?im)^\s*(sysname\s+|user-interface\s+|stelnet\s+server\s+|#\s*!?Software Version)',txt):abort(400,'Configuration Huawei non identifiée ou mixte')
        j=secrets.token_hex(16);d=storage/j;d.mkdir(mode=0o700);(d/'source.cfg').write_bytes(raw)
        try:run_worker(root,python,'huawei_a7_normalize.py',['--source',d/'source.cfg','--out',d/'normalized'])
        except RuntimeError:abort(422,'Normalisation impossible')
        session['a7_job']=j;return redirect(url_for('huawei_a7.detail',j=j))
    @bp.get('/jobs/<j>')
    def detail(j):
        d=job(j);folder=normalized(d);p=read(d/'normalized/parsing_summary.json');ir=read(folder/'normalized.json');tr=read(folder/'trace.json');report=read(d/'audit/before.json') if (d/'audit/before.json').exists() else None
        return page('''<section><h2>Phase 1 — Analyse technique</h2><p>SHA-256 : <small>{{p.source_sha256}}</small></p><div class="cards">{% for k in ['extracted','pending','errors'] %}<div>{{k}}<h2>{{p[k]}}</h2></div>{% endfor %}</div><p>Nom : {{ir.system.identity.hostname}} · Interfaces : {{ir.interfaces|length}}</p><p>Syntaxe VRP non certifiée · exhaustivité non vérifiée.</p><a class="download" href="{{url_for('huawei_a7.download',j=j,kind='ir')}}">IR JSON</a> · <a class="download" href="{{url_for('huawei_a7.download',j=j,kind='parsing')}}">Parsing JSON</a></section><section><h2>Phase 2 — Audit adaptatif et guidé</h2>{% if not report %}<form method="post" action="{{url_for('huawei_a7.audit',j=j)}}"><input type="hidden" name="csrf" value="{{csrf}}"><button>Lancer Huawei61</button></form>{% else %}<div class="cards">{% for k,v in report.counts.items() %}<div class="{{k}}">{{k}}<h2>{{v}}</h2></div>{% endfor %}</div><p>Conformité globale indéterminée si preuves insuffisantes.</p><a href="{{url_for('huawei_a7.download',j=j,kind='audit')}}">Audit JSON</a> · <a href="{{url_for('huawei_a7.download',j=j,kind='requests')}}">Demandes A6</a> · <a href="{{url_for('huawei_a7.download',j=j,kind='submission')}}">Modèle de réponse</a><table><tr><th>Contrôle</th><th>Statut</th><th>Motif</th></tr>{% for r in report.results %}<tr><td>{{r.id}} {{r.title}}</td><td class="{{r.status}}">{{r.status}}</td><td>{{r.reason}}</td></tr>{% endfor %}</table><h3>Réaudit guidé</h3><p>Complément de politique JSON approuvé. Pas d'injection de configuration. Attestation déclarative.</p><form method="post" action="{{url_for('huawei_a7.apply',j=j)}}" enctype="multipart/form-data"><input type="hidden" name="csrf" value="{{csrf}}"><input type="file" name="submission" accept=".json" required><button>Réévaluer</button></form><p><button onclick="window.print()">Imprimer / PDF</button></p>{% if comparison %}<h3>Comparaison avant/après</h3><pre>{{comparison|tojson(indent=2)}}</pre><a href="{{url_for('huawei_a7.download',j=j,kind='comparison')}}">Comparaison JSON</a> · <a href="{{url_for('huawei_a7.download',j=j,kind='after')}}">Audit après JSON</a>{% endif %}{% endif %}</section>''',j=j,p=p,ir=ir,report=report,csrf=token(),comparison=read(d/'review/comparison.json') if (d/'review/comparison.json').exists() else None)
    @bp.post('/jobs/<j>/audit')
    def audit(j):
        check();d=job(j)
        if (d/'audit').exists():abort(409)
        try:cli(d,'plan',d/'audit')
        except RuntimeError:abort(422,'Audit impossible')
        return redirect(url_for('huawei_a7.detail',j=j))
    @bp.post('/jobs/<j>/review')
    def apply(j):
        check();d=job(j)
        if not (d/'audit/before.json').exists() or (d/'review').exists():abort(409)
        f=request.files.get('submission');raw=f.stream.read(MAX+1) if f else b''
        if not raw or len(raw)>MAX:abort(400)
        try:sub=json.loads(raw)
        except (ValueError,UnicodeError):abort(400)
        if not isinstance(sub,dict):abort(400)
        expected=read(d/'audit/submission.example.json')
        if any(sub.get(k)!=expected[k] for k in ('source_sha256','baseline_sha256','policy_sha256')):abort(409)
        path=d/'submission.json';path.write_bytes(raw)
        try:cli(d,'apply',d/'review',['--submission',path])
        except RuntimeError:abort(422,'Réponse refusée par A6')
        return redirect(url_for('huawei_a7.detail',j=j))
    @bp.get('/jobs/<j>/download/<kind>')
    def download(j,kind):
        d=job(j);folder=normalized(d);files={'ir':folder/'normalized.json','parsing':d/'normalized/parsing_summary.json','audit':d/'audit/before.json','requests':d/'audit/requests.json','submission':d/'audit/submission.example.json','comparison':d/'review/comparison.json','after':d/'review/after.json'}
        if kind not in files or not files[kind].is_file():abort(404)
        return send_file(files[kind],as_attachment=True,download_name=kind+'.json',mimetype='application/json',max_age=0)
    app.register_blueprint(bp)
    @app.after_request
    def navigation(response):
        if request.path=='/' and response.status_code==200 and response.mimetype=='text/html' and not response.direct_passthrough and not response.headers.get('Content-Encoding'):
            html=response.get_data(as_text=True);link='<div style="padding:10px;text-align:center;background:#17365d"><a style="color:white" href="/huawei/">Huawei VRP — ouvrir NetAudit</a></div>'
            html,n=re.subn(r'(<body\b[^>]*>)',lambda m:m.group(1)+link,html,count=1,flags=re.I)
            if n:response.set_data(html);response.headers.pop('ETag',None)
        if request.path.startswith('/huawei/'):
            response.headers['Cache-Control']='no-store';response.headers['X-Content-Type-Options']='nosniff';response.headers['Referrer-Policy']='no-referrer'
        return response
    return app

def main():
    p=argparse.ArgumentParser();p.add_argument('--huawei',required=True);p.add_argument('--huawei-python',default=sys.executable);p.add_argument('--port',type=int,default=5000);p.add_argument('--app-object',default='app');a=p.parse_args();os.umask(0o077)
    mod=importlib.import_module('webapp_cis90_v2.app');obj=getattr(mod,a.app_object,None)
    if obj is None and a.app_object=='app':obj=getattr(mod,'create_app',None)
    app=obj if isinstance(obj,Flask) else obj() if callable(obj) else None
    if not isinstance(app,Flask):raise SystemExit('Flask app introuvable; préciser --app-object')
    if not app.secret_key:app.secret_key=secrets.token_hex(32)
    app.config['SESSION_COOKIE_HTTPONLY']=True;app.config['SESSION_COOKIE_SAMESITE']='Strict'
    # Local single-user prototype; not an authenticated multi-user server.
    storage=Path(tempfile.mkdtemp(prefix='netaudit-a7-'))
    create_extension(app,a.huawei,a.huawei_python,storage)
    app.run(host='127.0.0.1',port=a.port,debug=False,use_reloader=False,threaded=False)
if __name__=='__main__':main()
