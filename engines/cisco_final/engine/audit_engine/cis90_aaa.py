"""CIS IOS15 v4.1.1 - première famille AAA (1.1.1 à 1.1.11).

Evaluateur pur du contrat RouterContractV1. Il ne modifie pas l'IR et n'appelle
pas l'ancien moteur CIS39. Une configuration partielle ne produit jamais un
FAIL pour une simple absence de preuve.
"""
from __future__ import annotations

from copy import deepcopy
from typing import Any

from dependencies.management import analyze_management
from schemas.router_contract_v1 import RouterContractV1

IDS = tuple(f'1.1.{i}' for i in range(1, 12))


def _result(cid: str, status: str, reason: str, paths: list[str], *, details=None) -> dict:
    return {'cis_id': cid, 'status': status, 'reason': reason,
            'ir_paths': paths, 'details': details or [], 'rule_family': 'AAA',
            'benchmark': 'CIS Cisco IOS 15 v4.1.1'}


def _missing(partial: bool, reason: str, cid: str, paths: list[str]) -> dict:
    return _result(cid, 'UNKNOWN' if partial else 'FAIL', reason, paths)


def _method_status(entry: dict, deps: dict, category: str, *, partial: bool) -> tuple[str, str]:
    methods = entry.get('methods')
    if entry.get('local_setting') == 'removed':
        return 'FAIL', 'Liste AAA explicitement supprimée'
    if entry.get('accounting_mode') == 'none':
        return 'FAIL', 'Accounting none explicite'
    if category == 'accounting' and entry.get('accounting_mode') not in ('start-stop', 'stop-only'):
        return ('UNKNOWN' if partial and entry.get('accounting_mode') is None else 'FAIL'), 'Mode accounting absent ou invalide'
    if not methods:
        return ('UNKNOWN' if partial and methods is None else 'FAIL'), 'Aucune méthode AAA prouvée'
    if all(m.get('method') == 'none' for m in methods):
        return 'FAIL', 'Méthode none seule'
    if category == 'accounting' and any(m.get('method') != 'group' for m in methods):
        return 'FAIL', 'Accounting exige un groupe serveur RADIUS/TACACS+'
    dependency_rows = [d for d in deps['aaa_groups'] if d['category'] == category
                       and d['service'] == entry.get('service') and d['name'] == entry.get('name')]
    problems = []
    for row in dependency_rows:
        problems.extend(g.get('status') for g in row['groups'] if g.get('status') in ('MISSING', 'UNKNOWN'))
    for row in deps['aaa_server_groups']:
        if any(g.get('name') == row['name'] for d in dependency_rows for g in d['groups']):
            problems.extend(member.get('status') for member in row['servers']
                            if member.get('status') in ('MISSING', 'UNKNOWN'))
    if 'MISSING' in problems:
        return 'FAIL', 'Référence AAA manquante dans configuration complète'
    if 'UNKNOWN' in problems:
        return 'UNKNOWN', 'Référence AAA non résolue dans extrait partiel'
    # Les protocol selectors sont valides syntaxiquement; leur atteignabilité est inconnue.
    return 'PASS', 'Liste configurée et références nommées résolues'


def _choose_candidates(cid: str, candidates: list[dict], deps: dict, category: str,
                       partial: bool, paths: list[str]) -> dict:
    if not candidates:
        return _missing(partial, 'Liste AAA requise absente', cid, paths)
    statuses = [_method_status(x, deps, category, partial=partial) for x in candidates]
    if any(status == 'PASS' for status, _ in statuses):
        return _result(cid, 'PASS', 'Au moins une liste applicable correctement configurée', paths,
                       details=[reason for _, reason in statuses])
    status = 'UNKNOWN' if any(s == 'UNKNOWN' for s, _ in statuses) else 'FAIL'
    return _result(cid, status, 'Aucune liste AAA applicable démontrée', paths,
                   details=[reason for _, reason in statuses])


def _line_kind(name: str) -> str | None:
    text = name.lower().strip()
    if text.startswith(('console', 'con ')):
        return 'console'
    if text.startswith('tty'):
        return 'tty'
    if text.startswith('vty'):
        return 'vty'
    return None


def _lines_result(cid: str, family: str, doc: dict, deps: dict, *, partial: bool) -> dict:
    paths = ['system.management.lines', 'system.aaa.authentication_method_lists']
    aaa = doc['system']['aaa']
    if aaa.get('enabled') is False:
        return _result(cid, 'FAIL', 'AAA désactivé explicitement', paths)
    if aaa.get('enabled') is None:
        return _missing(partial, 'AAA global non configuré', cid, paths)
    lists = {(x.get('name'), x.get('service')): x
             for x in aaa.get('authentication_method_lists') or []
             if x.get('local_setting') != 'removed'}
    if family == 'vty':
        rows = [{'authentication': {'method': x['authentication_method'],
                                    'method_list': x['aaa_method_list']['name']}}
                for x in deps['effective_vty']]
    else:
        rows = [x for x in doc['system']['management'].get('lines') or []
                if _line_kind(str(x.get('name') or '')) == family]
    if not rows:
        if family == 'tty':
            return _result(cid, 'UNKNOWN', 'Présence et authentification des lignes TTY non prouvées; show line requis', paths)
        return _missing(partial, f'Aucune ligne {family} applicable observée', cid, paths)
    unknown = False
    for line in rows:
        auth = line.get('authentication') or {}
        if auth.get('method') is None:
            unknown |= partial
            if not partial:
                return _result(cid, 'FAIL', f'Authentification AAA absente sur ligne {family}', paths)
            continue
        if auth.get('method') != 'aaa':
            return _result(cid, 'FAIL', f'Ligne {family} utilise {auth.get("method")} et non AAA', paths)
        name = auth.get('method_list')
        if not name:
            unknown = True  # Aucun nom explicite; ne pas inventer default.
            continue
        entry = lists.get((name, 'login'))
        if entry is None:
            if not partial:
                return _result(cid, 'FAIL', f'Liste login {name} introuvable', paths)
            unknown = True
            continue
        status, _ = _method_status(entry, deps, 'authentication', partial=partial)
        if status == 'FAIL':
            return _result(cid, 'FAIL', f'Liste login {name} invalide', paths)
        if status == 'UNKNOWN':
            unknown = True
    return _result(cid, 'UNKNOWN' if unknown else 'PASS',
                   f'Lignes {family}: ' + ('preuves partielles' if unknown else 'AAA login résolu'), paths)


def evaluate_aaa(ir: RouterContractV1 | dict, *, partial_config: bool = True) -> list[dict]:
    """Retourne exactement 11 verdicts, sans mutation de l'IR ni inférence de secrets."""
    doc = (ir.model_dump(mode='json') if isinstance(ir, RouterContractV1) else
           RouterContractV1.model_validate(deepcopy(ir)).model_dump(mode='json'))
    deps = analyze_management(doc, partial_config=partial_config)
    aaa = doc['system']['aaa']
    enabled = aaa.get('enabled')
    results = []
    if enabled is None:
        results.append(_missing(partial_config, 'aaa new-model non prouvé', '1.1.1', ['system.aaa.enabled']))
    else:
        results.append(_result('1.1.1', 'PASS' if enabled else 'FAIL',
                               'AAA new-model actif' if enabled else 'no aaa new-model effectif',
                               ['system.aaa.enabled']))
    if enabled is False:
        for index in (2, 3):
            results.append(_result(f'1.1.{index}', 'FAIL', 'AAA global désactivé', ['system.aaa.enabled']))
    elif enabled is None:
        for index in (2, 3):
            results.append(_missing(partial_config, 'AAA global non configuré', f'1.1.{index}', ['system.aaa.enabled']))
    else:
        login = [x for x in aaa.get('authentication_method_lists') or [] if x.get('service') == 'login']
        enable = [x for x in aaa.get('authentication_method_lists') or []
                  if x.get('service') == 'enable' and x.get('name') == 'default']
        paths = ['system.aaa.authentication_method_lists']
        results.append(_choose_candidates('1.1.2', login, deps, 'authentication', partial_config, paths))
        results.append(_choose_candidates('1.1.3', enable, deps, 'authentication', partial_config, paths))
    for number, kind in ((4, 'console'), (5, 'tty'), (6, 'vty')):
        results.append(_lines_result(f'1.1.{number}', kind, doc, deps, partial=partial_config))
    for number, service in ((7, 'commands'), (8, 'connection'), (9, 'exec'), (10, 'network'), (11, 'system')):
        cid = f'1.1.{number}'
        path = ['system.aaa.accounting_method_lists']
        if enabled is False:
            results.append(_result(cid, 'FAIL', 'AAA global désactivé', path))
            continue
        if enabled is None:
            results.append(_missing(partial_config, 'AAA global non configuré', cid, path))
            continue
        applicable = [x for x in aaa.get('accounting_method_lists') or [] if x.get('service') == service]
        if service == 'commands':
            applicable = [x for x in applicable if x.get('privilege_level') == 15]
        results.append(_choose_candidates(cid, applicable, deps, 'accounting', partial_config, path))
    assert tuple(x['cis_id'] for x in results) == IDS
    return results
