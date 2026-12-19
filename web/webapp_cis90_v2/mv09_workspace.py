"""MV09 additive UI orchestrator: delegates all verdicts to MV08; never invents proofs."""
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
import tempfile
import zipfile

from flask import Blueprint, jsonify, render_template, request, session

bp = Blueprint('mv09_workspace', __name__)
MAX_CONFIG = 1024 * 1024
MAX_ZIP = 15 * 1024 * 1024
MAX_UNPACKED = 30 * 1024 * 1024
MAX_FILES = 160
VALID_VENDORS = {'cisco', 'juniper', 'fortinet'}
VALID_EXT = {'.cfg', '.conf', '.txt', '.log', '.show'}


def _csrf():
    import secrets
    token = session.get('csrf') or secrets.token_urlsafe(24)
    session['csrf'] = token
    return token


def _authorized():
    from flask import abort
    if request.headers.get('X-CSRF-Token') != session.get('csrf') or not session.get('csrf'):
        abort(403)


def _engine():
    p = Path(os.environ.get('NETAUDIT_MV08_CLI', str(Path.home() / 'projet-6nlg/NETAUDIT_MV08/netaudit.py'))).expanduser().resolve()
    if not p.is_file():
        raise ValueError('Moteur MV08 indisponible. Définir NETAUDIT_MV08_CLI vers netaudit.py.')
    return p


def _run(args):
    try:
        r = subprocess.run([sys.executable, str(_engine()), *map(str, args)], text=True,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=180,
                           env={**os.environ, 'PYTHONDONTWRITEBYTECODE': '1'})
    except subprocess.TimeoutExpired:
        raise ValueError('Délai maximum dépassé pour le moteur MV08.')
    if r.returncode:
        # Do not expose source configs, secrets or arbitrary subprocess stderr to clients.
        raise ValueError('Moteur MV08 en échec (code %s) ; consulter les journaux WSL.' % r.returncode)


def _data(out):
    p = out / 'audit.json'
    if not p.is_file():
        raise ValueError('Le moteur MV08 n’a pas généré audit.json.')
    j = json.loads(p.read_text(encoding='utf-8'))
    rows = j.get('controls', [])
    # Only public summary fields, no native source/evidence/raw secrets.
    safe = [{'id': str(x.get('id',''))[:80], 'title': str(x.get('title',''))[:160],
             'verdict': str(x.get('verdict','UNKNOWN'))} for x in rows]
    return {'vendor': j.get('vendor'), 'mode': j.get('mode'), 'counts': j.get('counts', {}),
            'controls': safe, 'input_sha256': j.get('input_sha256'),
            'real_equipment_validated': False}


def _validate_manifest(m, files):
    if not isinstance(m, dict) or not isinstance(m.get('devices'), list) or not isinstance(m.get('links'), list):
        raise ValueError('Manifeste: devices et links doivent être des listes.')
    ds = m['devices']
    if not 2 <= len(ds) <= 25:
        raise ValueError('Topologie: entre 2 et 25 équipements.')
    ids = set(); configs = set()
    for d in ds:
        if not isinstance(d, dict) or not re.fullmatch('[A-Za-z0-9_-]{1,32}', str(d.get('id',''))):
            raise ValueError('Identifiant équipement incorrect.')
        if d['id'] in ids: raise ValueError('Identifiants dupliqués.')
        ids.add(d['id'])
        if d.get('vendor') != 'cisco': raise ValueError('NDTS topologique actuel limité aux routeurs Cisco IOS.')
        cfg = str(d.get('config',''))
        if cfg not in files: raise ValueError('Configuration absente du ZIP: ' + cfg[:80])
        configs.add(cfg)
    links = set()
    for l in m['links']:
        if not isinstance(l, dict): raise ValueError('Lien invalide.')
        ends = []
        for x in ('a','b'):
            endpoint = l.get(x)
            if not isinstance(endpoint,dict) or endpoint.get('device') not in ids or not re.fullmatch(r'[A-Za-z0-9/_.:-]{1,80}', str(endpoint.get('interface',''))):
                raise ValueError('Extrémité de liaison invalide.')
            ends.append((endpoint['device'],endpoint['interface']))
        if ends[0] == ends[1]: raise ValueError('Lien sur la même interface.')
        key = tuple(sorted(ends))
        if key in links: raise ValueError('Lien dupliqué.')
        links.add(key)
    return {'devices':len(ids), 'links':len(links), 'ids':list(sorted(ids))}


def _unzip(blob, dst):
    if len(blob) > MAX_ZIP: raise ValueError('Archive trop volumineuse.')
    files={}; size=0
    with zipfile.ZipFile(io.BytesIO(blob)) as z:
        if len(z.infolist()) > MAX_FILES: raise ValueError('Trop de fichiers dans le ZIP.')
        for item in z.infolist():
            if item.is_dir(): continue
            name=item.filename.replace('\\','/')
            path=PurePosixPath(name)
            if path.is_absolute() or '..' in path.parts or ':' in name or not name or item.file_size > MAX_CONFIG*4:
                raise ValueError('Chemin ou fichier interdit dans le ZIP.')
            if item.external_attr >> 16 & 0o170000 == 0o120000:
                raise ValueError('Lien symbolique interdit dans le ZIP.')
            size += item.file_size
            if size > MAX_UNPACKED: raise ValueError('Archive décompressée trop volumineuse.')
            # Only allow known text/JSON payloads.
            if path.suffix.lower() not in VALID_EXT | {'.json'}: continue
            target=(dst / str(path)).resolve()
            if not target.is_relative_to(dst.resolve()): raise ValueError('Chemin non sûr.')
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(z.read(item))
            files[name]=target
    return files


@bp.get('/mv09')
def workspace():
    return render_template('mv09_workspace.html', csrf=_csrf())


@bp.post('/api/mv09/individual')
def individual():
    _authorized()
    f = request.files.get('configuration')
    vendor = request.form.get('vendor')
    if vendor not in VALID_VENDORS or not f or Path(f.filename or '').suffix.lower() not in VALID_EXT:
        return jsonify(error='Constructeur ou fichier non valide.'), 422
    raw=f.read(MAX_CONFIG+1)
    if not raw or len(raw)>MAX_CONFIG:return jsonify(error='Configuration vide ou > 1 Mio.'),422
    try:
        with tempfile.TemporaryDirectory(prefix='netaudit-mv09-') as t:
            root=Path(t); inp=root/'config.cfg';inp.write_bytes(raw)
            out=root/'result'
            args=['config', inp, '--vendor',vendor,'--out',out]
            extra=request.files.get('evidence')
            if extra and extra.filename:
                if vendor == 'cisco':
                    raise ValueError('Preuves Cisco : utiliser la section Résolution UNKNOWN dédiée.')
                if not extra.filename.lower().endswith('.zip'):
                    raise ValueError('Les preuves complémentaires doivent être au format ZIP.')
                device_id=request.form.get('device_id','')
                if not re.fullmatch('[A-Za-z0-9_-]{1,32}',device_id):
                    raise ValueError('Indiquer un identifiant équipement valide.')
                edir=root/'evidence';edir.mkdir()
                _unzip(extra.read(MAX_ZIP+1),edir)
                args.extend(['--evidence',edir,'--device-id',device_id])
            fixture = request.form.get('lab_fixture', '').strip()

            if fixture:
                allowed = {
                    'fortinet': {
                        'fortigate-compliant',
                        'fortigate-noncompliant'
                    },
                    'juniper': {
                        'juniper-junos-compliant',
                        'juniper-junos-noncompliant'
                    }
                }

                if fixture not in allowed.get(vendor, set()):
                    raise ValueError('Profil LAB incompatible.')

                if request.form.get('confirm_lab') != 'true':
                    raise ValueError('Confirmer le mode LAB synthetique.')

                args.extend(['--lab-fixture', fixture])

            _run(args)
            payload=_data(out)

            candidate_file = out / 'evidence_candidates.json'

            if candidate_file.is_file():
                report = json.loads(
                    candidate_file.read_text(encoding='utf-8')
                )

                candidates = [
                    {
                        k: row.get(k)
                        for k in (
                            'id',
                            'static_verdict',
                            'candidate_verdict',
                            'candidate_reason',
                            'qualification',
                            'actual_audit_verdict'
                        )
                    }
                    for row in report.get('results', [])
                ]

                native_unknown = sum(
                    row['verdict'] == 'UNKNOWN'
                    for row in payload['controls']
                )

                resolved = [
                    row for row in candidates
                    if row['static_verdict'] == 'UNKNOWN'
                    and row['candidate_verdict']
                    in ('PASS', 'FAIL', 'NA', 'NOT_APPLICABLE')
                    and row['actual_audit_verdict'] == 'UNKNOWN'
                ]

                payload['complementarity'] = {
                    'mode': report.get('mode'),
                    'native_unknown': native_unknown,
                    'candidate_resolved': len(resolved),
                    'hypothetical_remaining_unknown':
                        native_unknown - len(resolved),
                    'actual_verdicts_unchanged':
                        report.get('actual_verdicts_unchanged'),
                    'evidence_truth_independently_verified':
                        report.get(
                            'evidence_truth_independently_verified'
                        ),
                    'automatic_application': False,
                    'candidates': candidates
                }

            payload['sha256']=hashlib.sha256(raw).hexdigest()
            if request.form.get('details') == '1':
                audit=json.loads((out/'audit.json').read_text())
                for safe, row in zip(payload['controls'], audit['controls']):
                    native=row.get('native') or {}
                    for key in ('reason','reference','lines','qualification','evaluation_layer','evidence_origin','applicability'):
                        if key in native: safe[key]=native[key]
                for key in ('diagnostics','ir','parsing'):
                    path=out/(key+'.json')
                    if path.is_file(): payload[key]=json.loads(path.read_text())
            return jsonify(payload)
    except (ValueError, UnicodeError, OSError, zipfile.BadZipFile) as e:
        return jsonify(error=str(e)[:240]),422


@bp.post('/api/mv09/topology')
def topology():
    _authorized()
    f=request.files.get('archive')
    if not f or not (f.filename or '').lower().endswith('.zip'):
        return jsonify(error='Importer une archive ZIP de la topologie.'),422
    blob=f.read(MAX_ZIP+1)
    try:
        with tempfile.TemporaryDirectory(prefix='netaudit-topo-') as t:
            root=Path(t); inp=root/'inputs';inp.mkdir()
            files=_unzip(blob,inp)
            if 'topology.json' not in files:raise ValueError('Le fichier topology.json est obligatoire.')
            manifest=json.loads(files['topology.json'].read_text(encoding='utf-8-sig'))
            info=_validate_manifest(manifest,files)
            results={}
            for d in manifest['devices']:
                out=root/('audit_'+d['id'])
                _run(['config',files[d['config']],'--vendor','cisco','--out',out])
                results[d['id']]=_data(out)
            summary={'topology':info,'individual':results,
                     'collective':{'status':'REQUIRES_NATIVE_CAPTURE_BUNDLE',
                                   'reason':'Le moteur NDTS exige son capture_contract.json et ses captures SHOW qualifiées. Aucun verdict collectif n’est inventé.'}}
            return jsonify(summary)
    except (ValueError, UnicodeError, OSError, KeyError, zipfile.BadZipFile, json.JSONDecodeError) as e:
        return jsonify(error=str(e)[:240]),422


@bp.post('/api/mv09/collective')
def collective():
    _authorized()
    f=request.files.get('bundle')
    case=request.form.get('case','')
    stamp=request.form.get('as_of','')
    if not re.fullmatch(r'[A-Za-z0-9_-]{1,80}',case) or not re.fullmatch(r'\d{4}-\d\d-\d\dT[\d:+\-.Z]{8,40}', stamp):
        return jsonify(error='case ou horodatage ISO-8601 invalide.'),422
    if not f or not f.filename.lower().endswith('.zip'):return jsonify(error='Bundle ZIP attendu.'),422
    blob=f.read(MAX_ZIP+1)
    try:
        with tempfile.TemporaryDirectory(prefix='netaudit-ndts-') as t:
            root=Path(t); inputs=root/'network';inputs.mkdir()
            files=_unzip(blob,inputs)
            if 'cases/'+case+'/inputs/capture_contract.json' not in files:
                raise ValueError('Structure MV08 attendue: cases/<case>/inputs/capture_contract.json')
            out=root/'ndts_out'
            _run(['bundle','--root',inputs,'--case',case,'--as-of',stamp,'--out',out])
            return jsonify(_data(out))
    except (ValueError, UnicodeError, OSError, KeyError, zipfile.BadZipFile, json.JSONDecodeError) as e:
        return jsonify(error=str(e)[:240]),422
