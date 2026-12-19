"""Catalogue en lecture seule du code 6NLG, limité aux modules documentés.

Pas d'explorateur arbitraire du disque : seuls des chemins explicitement
autorisés sont exposés par l'interface locale.
"""
from __future__ import annotations

from pathlib import Path

MAX_SOURCE_BYTES = 220_000

SOURCE_GROUPS = (
    ("Proxy — parsing / IR / audit", (
        "proxy_engine/proxy_audit_validation/parse_normalize_proxy_v3.py",
        "proxy_engine/proxy_audit_validation/normalize_proxy_v5.py",
        "proxy_engine/proxy_audit_validation/foundations.py",
        "proxy_engine/6NLG_PROXY_AUDIT_FINAL_V3.py",
        "netaudit_proxy/worker.py",
    )),
    ("Parsing TTP", (
        "parser/run_ttp.py",
        "parser/admin_secrets.py",
        "parser/routing_secrets.py",
    )),
    ("Normalisation IR", (
        "normalizer/engine.py",
        "normalizer/domains/services.py",
        "schemas/router_contract_v1.py",
    )),
    ("Moteur d'audit CIS90", (
        "audit_engine/cis90_all.py",
        "audit_engine/cis90_aaa.py",
        "audit_engine/operational_evidence.py",
        "dependencies/management.py",
    )),
)

TEMPLATE_DIR = "templates/cisco_ios"


def build_catalog(root: Path) -> list[dict]:
    """Retourne uniquement les sources connues et présentes dans le projet."""
    base = root.resolve()
    rows = []
    for group, paths in SOURCE_GROUPS:
        for relative in paths:
            candidate = base / relative
            if candidate.is_file() and not candidate.is_symlink():
                rows.append({"group": group, "path": relative, "name": candidate.name})

    templates = base / TEMPLATE_DIR
    if templates.is_dir() and not templates.is_symlink():
        for candidate in sorted(templates.rglob("*.ttp")):
            if candidate.is_symlink() or not candidate.is_file():
                continue
            relative = candidate.relative_to(base).as_posix()
            rows.append({"group": "Templates TTP", "path": relative,
                         "name": candidate.name})
    return rows


def read_catalog_source(root: Path, selected: str, catalog: list[dict]) -> str:
    allowed = {entry["path"] for entry in catalog}
    if selected not in allowed:
        raise KeyError("Script non autorisé")
    base = root.resolve()
    path = base / selected
    # Vérification finale, y compris contre les liens symboliques intermédiaires.
    target = path.resolve(strict=True)
    if not target.is_relative_to(base) or not target.is_file():
        raise KeyError("Chemin source invalide")
    if target.stat().st_size > MAX_SOURCE_BYTES:
        raise ValueError("Script trop volumineux pour l'affichage")
    return target.read_text(encoding="utf-8")
