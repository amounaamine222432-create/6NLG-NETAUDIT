"""Flask routes added to the existing local application; session-bound results."""
from pathlib import Path
from collections import OrderedDict
from io import BytesIO
from threading import RLock
import os,sys,subprocess,tempfile,time,json,secrets,hashlib,importlib.util
from datetime import datetime,timezone
from flask import request,session,abort,jsonify,send_file
from werkzeug.utils import secure_filename
from .uploads import unpack,MAX_UPLOAD
from .reports import LABELS,file_for

BASE=Path(__file__).resolve().parents[1]
TTL=1800
MAX_REPORT=12*1024*1024

class ProxyReports:
    def __init__(self):self.data=OrderedDict();self.lock=RLock()
    def purge(self):
        now=time.monotonic()
        for k in list(self.data):
            if self.data[k][0]<now:self.data.pop(k,None)
    def put(self,r):
        with self.lock:
            self.purge();key=secrets.token_urlsafe(24);self.data[key]=(time.monotonic()+TTL,r)
            while len(self.data)>4:self.data.popitem(last=False)
            return key
    def get(self,k):
        with self.lock:
            self.purge();return self.data.get(k,(None,None))[1]
    def drop(self,k):
        with self.lock:self.data.pop(k,None)

def invoke(raw,name,vendor,scope,profile,entry=''):
    with tempfile.TemporaryDirectory(prefix='6nlg-proxy-') as storage:
        root=Path(storage)/'input';root.mkdir(mode=0o700)
        main,files=unpack(root,raw,name,vendor,entry)
        out=Path(storage)/'result.json';env=os.environ.copy();env.pop('PYTHONPATH',None);env.pop('PYTHONHOME',None)
        cmd=[sys.executable,'-I',str(BASE/'netaudit_proxy/worker.py'),'--root',str(root),'--entry',str(main),'--vendor',vendor,'--scope',scope,'--profile',profile,'--out',str(out)]
        try:r=subprocess.run(cmd,cwd=BASE,env=env,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=45,check=False)
        except subprocess.TimeoutExpired:raise ValueError('Limite de temps atteinte. Réduire le périmètre ou les includes.') from None
        if r.returncode or not out.is_file():
            if r.returncode==2:
                try:message=json.loads(r.stdout)['error']
                except (ValueError,KeyError):message='Configuration non analysable.'
                raise ValueError(message)
            raise RuntimeError('Échec du worker isolé ou limite de ressources atteinte.')
        if out.stat().st_size>MAX_REPORT:raise ValueError('Résultats trop volumineux ; réduire le périmètre.')
        result=json.loads(out.read_text(encoding='utf-8'))
        result['files']=files;result['meta'].update(filename=name,upload_sha256=hashlib.sha256(raw).hexdigest(),created_at=datetime.now(timezone.utc).isoformat())
        return result

def install(app):
    store=ProxyReports()
    def csrf():
        if not session.get('csrf') or not secrets.compare_digest(session['csrf'],request.headers.get('X-CSRF-Token','')):abort(403)
    @app.post('/api/proxy/analyze')
    def proxy_analyze():
        csrf()
        try:
            vendor=request.form.get('vendor','');scope=request.form.get('scope','');profile=request.form.get('profile','actual')
            if vendor not in ('squid','nginx') or scope not in ('partial','complete') or profile not in ('actual','lab'):raise ValueError('Technologie, portée ou profil invalide.')
            f=request.files.get('file')
            if not f or not f.filename:raise ValueError('Choisir un fichier de configuration.')
            name=secure_filename(f.filename)
            if not name:raise ValueError('Nom du fichier invalide.')
            raw=f.stream.read(MAX_UPLOAD+1)
            report=invoke(raw,name,vendor,scope,profile,request.form.get('entry','').strip())
            for old in session.get('proxy_reports',[]):store.drop(old)
            key=store.put(report);session['proxy_reports']=[key]
            pdf_available=importlib.util.find_spec('reportlab') is not None
            links={k:{'label':v,'url':f'/proxy-reports/{key}/{k}'} for k,v in LABELS.items() if k!='final_pdf' or pdf_available}
            return jsonify(ok=True,identifier=key,downloads=links,**report)
        except ValueError as exc:return jsonify(ok=False,error=str(exc)),422
        except (RuntimeError,OSError,UnicodeError):return jsonify(ok=False,error='Le pipeline Proxy n’a pas pu terminer le calcul.'),500
    @app.post('/api/proxy/clear')
    def proxy_clear():
        csrf()
        for old in session.pop('proxy_reports',[]):store.drop(old)
        return jsonify(ok=True)
    @app.get('/proxy-reports/<identifier>/<kind>')
    def proxy_report(identifier,kind):
        if identifier not in session.get('proxy_reports',[]) or kind not in LABELS:abort(404)
        report=store.get(identifier)
        if not report:abort(404)
        try:data,name,mime=file_for(report,kind)
        except ImportError:abort(503,'Le module ReportLab est requis pour le PDF.')
        return send_file(BytesIO(data),mimetype=mime,as_attachment=True,download_name=f"6nlg_{report['meta']['vendor']}_{name}",max_age=0)
    return app
