"""Bounded, text-only upload handling. Never extract a ZIP blindly."""
from pathlib import Path, PurePosixPath
from io import BytesIO
import stat, zipfile, re, hashlib

MAX_UPLOAD = 1024 * 1024
MAX_EXPANDED = 2 * 1024 * 1024
MAX_FILES = 64
TEXT_SUFFIXES = {'.conf','.cfg','.txt','.types','.inc','.acl','.list','.map',''}
VENDORS = {'squid','nginx'}

def safe_path(value):
    if not isinstance(value, str) or not value or len(value) > 240 or '\\' in value or ':' in value or any(ord(c)<32 for c in value):
        raise ValueError('Chemin de fichier invalide.')
    p=PurePosixPath(value)
    if p.is_absolute() or any(x in ('.','..') or x.startswith('.') for x in value.split('/')) or not p.parts or any(not re.fullmatch(r'[A-Za-z0-9_+@.\-]+', x) for x in p.parts):
        raise ValueError('Chemin de fichier non autorisé.')
    return p

def validate_text(raw):
    if not raw or b'\0' in raw:
        raise ValueError('Fichier vide ou binaire.')
    try: text=raw.decode('utf-8-sig')
    except UnicodeDecodeError: raise ValueError('Les fichiers doivent être en UTF-8.') from None
    if re.search(r'-----BEGIN [^\n]*PRIVATE KEY-----', text):
        raise ValueError('Les clés privées ne doivent pas être importées.')
    return text

def place(root, rel, raw):
    p=root.joinpath(*rel.parts)
    if p.suffix.lower() not in TEXT_SUFFIXES:
        raise ValueError('Seuls les fichiers de configuration texte sont acceptés dans le ZIP.')
    validate_text(raw)
    if p.exists(): raise ValueError('Chemin en double dans le ZIP.')
    p.parent.mkdir(parents=True,exist_ok=True)
    p.write_bytes(raw)
    return p

def unpack(root, raw, filename, vendor, entry=''):
    if vendor not in VENDORS or not raw or len(raw)>MAX_UPLOAD:
        raise ValueError('Technologie ou taille du fichier invalide (maximum 1 Mio).')
    root=Path(root).resolve()
    if Path(filename).suffix.lower()=='.zip':
        files=[];total=0;seen=set()
        try:
            with zipfile.ZipFile(BytesIO(raw)) as z:
                infos=z.infolist()
                if len(infos)>MAX_FILES*2:raise ValueError('Trop de fichiers ou répertoires dans le ZIP.')
                for info in infos:
                    rel=safe_path(info.filename.rstrip('/'))
                    mode=(info.external_attr>>16)&0o170000
                    if info.flag_bits&1 or (mode not in (0,stat.S_IFREG,stat.S_IFDIR)):
                        raise ValueError('Lien, fichier spécial ou archive chiffrée refusé.')
                    if info.is_dir():continue
                    if len(files)>=MAX_FILES or info.file_size>MAX_EXPANDED-total:
                        raise ValueError('ZIP trop volumineux après extraction (2 Mio / 64 fichiers).')
                    if rel.as_posix().casefold() in seen:raise ValueError('Chemin en double dans le ZIP.')
                    seen.add(rel.as_posix().casefold())
                    with z.open(info) as f: data=f.read(MAX_EXPANDED-total+1)
                    if len(data)!=info.file_size or total+len(data)>MAX_EXPANDED:raise ValueError('Taille ZIP invalide.')
                    total+=len(data);files.append(place(root,rel,data))
        except (zipfile.BadZipFile,RuntimeError,NotImplementedError,OSError) as e:
            raise ValueError('Archive ZIP invalide ou non prise en charge.') from None
        if entry:
            main=root.joinpath(*safe_path(entry).parts)
            if main not in files:raise ValueError('Le fichier principal indiqué est absent du ZIP.')
        else:
            candidates=[p for p in files if p.name.lower()==vendor+'.conf']
            if len(candidates)!=1:raise ValueError('Indiquer le chemin du fichier principal dans le ZIP (ex. nginx.conf).')
            main=candidates[0]
        if any(not p.is_relative_to(main.parent) for p in files):
            raise ValueError('Tous les includes doivent appartenir au répertoire du fichier principal et à ses sous-répertoires.')
    else:
        if entry:raise ValueError('Le chemin principal ne concerne que les ZIP.')
        if Path(filename).suffix.lower() not in {'.conf','.cfg','.txt'}:raise ValueError('Extension non prise en charge.')
        main=place(root,PurePosixPath(vendor+'.conf'),raw);files=[main]
    return main, [{'path':p.relative_to(root).as_posix(),'sha256':hashlib.sha256(p.read_bytes()).hexdigest(),'bytes':p.stat().st_size} for p in sorted(files)]
