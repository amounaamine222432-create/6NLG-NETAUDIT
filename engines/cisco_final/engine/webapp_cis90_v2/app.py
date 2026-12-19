"""Flask CIS90 autonome : deux phases observables et rapports téléchargeables.

Les uploads et secrets ne sont pas persistés ; seul un instantané expurgé est
gardé en mémoire dans la session d'analyse avec durée de vie limitée.
"""
from __future__ import annotations

from collections import Counter, OrderedDict
from datetime import datetime, timezone
from io import BytesIO
import hashlib
import base64
import json
import os
from pathlib import Path
from ipaddress import ip_address
import secrets
from threading import RLock
import time

from flask import Flask, abort, jsonify, render_template, request, send_file, session
from werkzeug.exceptions import HTTPException
from werkzeug.utils import secure_filename

from webapp_cis90_v2 import fusion_workflow as workflow
from webapp_cis90_v2 import two_phase_reports as five
from cisco_defaults.integration_contract import prepare_snapshot
from parser.platform import unsupported_platform
from normalizer.engine import normalize_captures
from parser.admin_secrets import redact_admin_secrets
from parser.routing_secrets import redact_routing_secrets
from webapp_cis90_v2.summary_reports import overview, parsing_overview, commands_by_section
from webapp_cis90_v2.nat_report import nat_findings
from webapp_cis90_v2.display import compact_display, readable_json
from webapp_cis90_v2.source_catalog import build_catalog, read_catalog_source

MAX_FILE_BYTES = 1024 * 1024
TTL_SECONDS = 30 * 60
CATALOGUE = Path(__file__).resolve().parents[1] / 'cis90_etape1_referentiel/CIS90_87_FORMALISATION_COMPLETE.json'


def safe_json(value):
    if hasattr(value, 'model_dump'):
        value = value.model_dump(mode='json')
    return json.loads(json.dumps(value, ensure_ascii=False, default=str))


def pipeline(text, *, include_ir=True):
    from parser.run_ttp import extract
    if unsupported_platform(text):
        raise ValueError("Plateforme non IOS détectée")
    parsed = extract(text, official=True)
    records = []
    for number, record in sorted(parsed.get('records', {}).items()):
        records.append({'line': number, 'family': record.get('family'),
                        'rule': record.get('rule'), 'values': safe_json(record.get('values')),
                        'context_lines': record.get('context_lines', [])})
    unmatched = [{'line': number, 'family': node.family}
                 for number, node in sorted(parsed.get('nodes', {}).items())
                 if node.kind == 'command' and number not in parsed.get('records', {})]
    parsing = {'schema': '6nlg.safe_ttp.v1', 'records': records, 'record_count': len(records),
               'ambiguous_lines': sorted(parsed.get('ambiguous_lines', [])),
               'unmatched_lines': unmatched, 'unmatched_count': len(unmatched),
               'unmatched_notice': 'Non reconnue par les règles TTP actuelles ; '
                                   'ce statut ne prouve pas une erreur de syntaxe IOS.'}
    ir = prepare_snapshot(safe_json(normalize_captures(parsed, os_family="ios"))) if include_ir else None
    return parsing, ir


def summarize_findings(findings):
    by_status = Counter(x['status'] for x in findings)
    return {status: by_status[status] for status in ('PASS', 'FAIL', 'UNKNOWN', 'NOT_APPLICABLE')}


def enrich_audit(audit):
    """Ajoute titres et remédiations de la source CIS sans modifier les verdicts."""
    source = json.loads(CATALOGUE.read_text(encoding='utf-8'))
    by_id = {item['cis_id']: item for item in source['automated_controls']}
    for finding in audit['automated']:
        spec = by_id.get(finding['cis_id'], {})
        finding['title'] = spec.get('title', finding['cis_id'])
        finding['remediation'] = spec.get('remediation_source', '')
    return audit


def legacy_view(native):
    rows=[]
    for x in native['controls']:
        row=dict(x,strict_status=x['status'],strict_reason=x['reason'],status=x['conditional_status'],reason=x['conditional_reason'])
        if x['conditional_only']:
            row['reason']='[Conditionnel] '+str(row['reason'])+' | Strict : '+x['status']
        rows.append(row)
    return enrich_audit(dict(automated=rows,manual=native['manual_controls'],counts=native['conditional_counts'],strict_counts=native['counts'],configuration_scope='COMPLETE' if native['completeness_declared'] else 'PARTIAL',scope_warning=('Verdicts conditionnels : complétude déclarée, non vérifiée ; défauts IOS '+('supposés.' if native['ios15_defaults_assumed'] else 'non supposés.') if native['completeness_declared'] else 'Mode partiel : aucune hypothèse de complétude ni de défaut IOS.')))


class TimedReports:
    def __init__(self):
        self._reports = OrderedDict()
        self._lock = RLock()

    def put(self, report):
        token = secrets.token_urlsafe(20)
        with self._lock:
            self._purge()
            self._reports[token] = (time.monotonic() + TTL_SECONDS, report)
            while len(self._reports) > 20:
                self._reports.popitem(last=False)
        return token

    def get(self, token):
        with self._lock:
            self._purge()
            item = self._reports.get(token)
            return item[1] if item else None

    def _purge(self):
        now = time.monotonic()
        for key in list(self._reports):
            if self._reports[key][0] <= now:
                del self._reports[key]


def create_app(test_config=None):
    app = Flask(__name__, template_folder='templates', static_folder='static')
    app.config.update(SECRET_KEY=os.environ.get('NETAUDIT_SECRET_KEY') or secrets.token_hex(32),
                      MAX_CONTENT_LENGTH=2 * MAX_FILE_BYTES + 128 * 1024,
                      SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE='Strict')
    if test_config:
        app.config.update(test_config)
    reports = TimedReports()

    @app.after_request
    def headers(response):
        response.headers['Cache-Control'] = 'no-store'
        response.headers['X-Content-Type-Options'] = 'nosniff'
        response.headers['Referrer-Policy'] = 'no-referrer'
        if response.mimetype == 'text/html' and request.path.startswith('/reports/'):
            response.headers['Content-Security-Policy'] = (
                "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'self'; script-src 'sha256-" + base64.b64encode(hashlib.sha256(five.SCRIPT.removeprefix("<script>").removesuffix("</script>").encode()).digest()).decode() + "'")
            response.headers['X-Frame-Options'] = 'SAMEORIGIN'
        else:
            response.headers['Content-Security-Policy'] = (
                "default-src 'self'; script-src 'self'; style-src 'self'; "
                "connect-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'")
            response.headers['X-Frame-Options'] = 'DENY'
        return response

    @app.get('/')
    def index():
        csrf = session.get('csrf') or secrets.token_urlsafe(24)
        session['csrf'] = csrf
        return render_template('index.html', csrf=csrf)

    @app.get('/code-source')
    def code_source():
        """Visualiseur de scripts : accès local uniquement, sans écriture."""
        try:
            if not ip_address(request.remote_addr or '').is_loopback:
                abort(403)
        except ValueError:
            abort(403)
        project_root = Path(__file__).resolve().parents[1]
        catalog = build_catalog(project_root)
        selected = request.args.get('file', '')
        if not selected and catalog:
            selected = catalog[0]['path']
        if selected and selected not in {entry['path'] for entry in catalog}:
            abort(404)
        source, warning = '', None
        if selected:
            try:
                source = read_catalog_source(project_root, selected, catalog)
            except (OSError, UnicodeError, ValueError) as exc:
                warning = str(exc)
        return render_template('source_browser.html', catalog=catalog,
                               selected=selected, source=source, warning=warning)

    @app.get('/api/health')
    def health():
        return jsonify({'status': 'ready', 'pipeline': 'ttp-ir-cis90', 'automated': 87, 'manual': 3})

    def read_upload(field="file"):
        csrf = request.headers.get('X-CSRF-Token') or ''
        if not session.get('csrf') or not secrets.compare_digest(session['csrf'], csrf):
            abort(403)
        upload = request.files.get(field)
        if not upload or not upload.filename:
            raise ValueError('Choisir une configuration .cfg ou .txt.')
        name = secure_filename(Path(upload.filename).name)
        if Path(name).suffix.lower() not in {'.cfg', '.txt'}:
            raise ValueError('Extension de configuration non prise en charge.')
        data = upload.stream.read(MAX_FILE_BYTES + 1)
        if not data or len(data) > MAX_FILE_BYTES or b'\x00' in data:
            raise ValueError('Fichier vide, binaire ou trop volumineux (1 Mio maximum).')
        text = data.decode('utf-8-sig')
        redacted = redact_admin_secrets(redact_routing_secrets(text))
        return name, text, redacted, hashlib.sha256(data).hexdigest()

    def scope_flag(field):
        value=request.form.get(field,'false')
        if value not in ('true','false'): raise ValueError('Complétude invalide.')
        return value=='true'

    def snapshot(name,source,redacted,digest,complete=None):
        parsing,ir=pipeline(source)
        p=dict(filename=name,sha256=digest,generated_at=datetime.now(timezone.utc).isoformat(),source=redacted,parsing=parsing,ir=ir,nat_diagnostics=nat_findings(ir,parsing))
        if complete is not None:
            p['native']=workflow.audit(ir,complete)
            p['audit']=legacy_view(p['native'])
            p['requests']=workflow.requests_for(p['native'])
            p['requests']['message']=p['requests']['message'].replace('Les preuves opérationnelles ou de périmètre sont à examiner séparément en phase 3 après fusion.','Les preuves opérationnelles ou de périmètre non disponibles restent à vérifier par l’administrateur, hors de cet audit statique.')
        return p

    def register(p):
        identifier=reports.put(p)
        session['reports']=(session.get('reports',[])+[identifier])[-10:]
        return identifier

    def visible(p,identifier):
        kinds=five.KINDS if 'audit' in p else ()
        d=dict(file=p['filename'],source_preview=p['source'],parsing=readable_json(p['parsing']),ir=compact_display(p['ir']),nat_diagnostics=p['nat_diagnostics'],downloads={k:f'/reports/{identifier}/{k}' for k in kinds},identifier=identifier)
        if 'audit' in p:d.update(audit=p['audit'],requirements=p['requests'],audit_options=dict(complete=p['native']['completeness_declared'],defaults=False))
        result = compact_display(d)
        # Preserve the entire safe canonical payload, including null and empty arrays.
        result.update(parsing=p['parsing'], ir=p['ir'])
        return result

    @app.post('/api/stage/<stage>')
    def analyze_stage(stage):
        if stage not in {'parsing','normalization','audit'}:abort(404)
        try:
            name,source,redacted,digest=read_upload()
            if request.form.get('defaults','false')!='false':raise ValueError('Les valeurs par défaut sont désactivées.')
            if stage!='audit':
                parsing,ir=pipeline(source,include_ir=stage!='parsing')
                return jsonify(ok=True,stage=stage,file=name,source_preview=redacted,parsing=parsing,ir=ir)
            p=snapshot(name,source,redacted,digest,scope_flag('complete'))
            return jsonify(ok=True,stage=stage,**visible(p,register(p)))
        except (ValueError,UnicodeError):return jsonify(ok=False,error='Configuration ou options invalides.'),422
        except HTTPException:raise
        except Exception:return jsonify(ok=False,error='Erreur de calcul du pipeline.'),500

    @app.post('/api/fusion/<identifier>')
    def fuse(identifier):
        try:
            name,source,redacted,digest=read_upload('initial')
            if identifier not in session.get('reports',[]):abort(404)
            initial=reports.get(identifier)
            if not initial or 'native' not in initial:abort(404)
            if not secrets.compare_digest(digest,initial['sha256']):raise ValueError('Le fichier initial ne correspond pas à l’audit.')
            if request.form.get('same_snapshot')!='true':raise ValueError('Confirmer le même équipement et instantané.')
            if request.form.get('defaults','false')!='false':raise ValueError('Defaults désactivés.')
            complete=scope_flag('merged_complete')
            n,s,r,h=read_upload('file')
            supplementary=snapshot(n,s,r,h)
            sid=register(supplementary)
            cfg,merge_report=workflow.safe_merge(source,s)
            result=dict(merge=merge_report,supplementary=visible(supplementary,sid),initial_id=identifier,supplementary_id=sid)
            if cfg is not None:
                if len(cfg.encode('utf-8'))>2*MAX_FILE_BYTES:raise ValueError('CFG fusionnée trop volumineuse.')
                merged=snapshot('configuration_fusionnee.cfg',cfg,redact_admin_secrets(redact_routing_secrets(cfg)),hashlib.sha256(cfg.encode()).hexdigest(),complete)
                mid=register(merged);result.update(merged=visible(merged,mid),merged_id=mid,comparison=workflow.compare(initial['native'],merged['native']))
            bundle=register(dict(fusion=result))
            result_downloads={k:f'/reports/{bundle}/{k}' for k in five.KINDS}
            return jsonify(ok=True,**result,downloads=result_downloads, fusion_id=bundle)
        except (ValueError,UnicodeError):return jsonify(ok=False,error='Fusion impossible : vérifier le fichier initial, les options, le complément et la déclaration d’instantané.'),422
        except HTTPException:raise
        except Exception:return jsonify(ok=False,error='Erreur de calcul de la fusion ou du réaudit.'),500

    @app.get('/reports/<identifier>/<kind>')
    def report_download(identifier, kind):
        if kind not in five.KINDS or identifier not in session.get('reports',[]):abort(404)
        package=reports.get(identifier)
        if not package:abort(404)
        fusion=package.get('fusion')
        if fusion:
            snapshots={}
            for role in ('initial','supplementary','merged'):
                token=fusion.get(role+'_id')
                if not token:continue
                if token not in session.get('reports',[]):abort(404)
                item=reports.get(token)
                if not item:abort(404)
                snapshots[role]=item
        elif 'audit' in package:snapshots={'initial':package}
        else:abort(404)
        # Use the same safe display projection as the existing API for parsing and IR.
        snapshots={role:{**item,'parsing':readable_json(item['parsing']),'ir':compact_display(item['ir'])} for role,item in snapshots.items()}
        output=five.render(kind,snapshots,fusion)
        return send_file(BytesIO(output.encode('utf-8')),mimetype='text/html',as_attachment=True,download_name=f'6nlg_{kind}.html')

    return app
