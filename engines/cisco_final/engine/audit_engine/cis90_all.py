"""Moteur CIS IOS15 v4.1.1: 87 contrôles automatisés, 3 manuels isolés.

Les évaluations sont conservatrices: UNKNOWN lorsqu'une preuve sémantique,
opérationnelle ou de contexte manque. Aucun secret n'est retourné.
"""
from __future__ import annotations

from copy import deepcopy
from ipaddress import ip_address, ip_network
import re

from audit_engine.cis90_aaa import evaluate_aaa
from audit_engine.operational_evidence import normalize_evidence
from dependencies.management import analyze_management
from schemas.router_contract_v1 import RouterContractV1

MANUAL_IDS = ('3.1.2', '3.2.1', '3.2.2')

# Known IOS 15 effective defaults, not universal compliance exemptions.
# A requirement for an explicit command may still require manual review.
IOS15_DEFAULTS = {
    'bootp_server_enabled': (True, 'Cisco IOS DHCP configuration guide, 12.4 / 15.x'),
    'dhcp_service_enabled': (True, 'Cisco IOS DHCP configuration guide, 12.4 / 15.x'),
    'identd_enabled': (False, 'CIS Cisco IOS 15 v4.1.1 2.1.5 default value'),
}

# Explications spécifiques aux limitations d'un audit basé exclusivement sur
# running-config. Ces métadonnées ne changent jamais le statut de la règle.
STATIC_UNKNOWN_GUIDANCE = {
    '1.1.5': ('Le fichier ne prouve pas quelles lignes TTY physiques existent ni leurs paramètres implicites.',
              'Inventaire physique TTY et authentification effective'),
    '1.2.3': ('L’absence de stanza AUX ne démontre pas l’absence physique de port AUX ni son état EXEC.',
              'Présence de la ligne AUX et état EXEC'),
    '1.2.6': ('Un timeout AUX non déclaré ne permet pas de prouver le timeout effectif sans connaître les lignes présentes.',
              'Présence de la ligne AUX et timeout effectif'),
    '1.2.8': ('Les lignes TTY et leurs paramètres implicites ne sont pas inventoriés par running-config.',
              'Présence des lignes TTY et timeout effectif'),
    '1.2.11': ('L’absence de stanza AUX ne démontre pas que le transport AUX est désactivé.',
               'Présence de la ligne AUX et transport effectif'),
    '1.5.1': ('La présence de SNMP est visible dans le fichier, mais son utilité métier ne l’est pas.',
              'Nécessité métier de SNMP'),
    '2.1.1.1.3': ('La configuration SSH ne prouve pas la taille des clés RSA réellement installées si aucun modulus explicite n’est connu.',
                  'Taille des clés RSA installées'),
    '2.4.4': ('L’absence de source-interface TFTP ne démontre pas que le client TFTP est utilisé.',
              'Usage effectif du client TFTP'),
    '3.1.4': ('L’obligation uRPF dépend du rôle et de la frontière de confiance de chaque interface.',
              'Interfaces auxquelles la politique de sécurité impose uRPF'),
}

APPLICABILITY_CONDITIONS = {
    '1.5.1': 'SNMP non utilisé dans le périmètre métier',
    '1.5.9': 'Au moins un groupe SNMPv3 configuré',
    '1.5.10': 'Au moins un utilisateur SNMPv3 configuré',
    '2.4.2': 'Serveur distant RADIUS ou TACACS+ utilisé',
    '2.4.4': 'Service client TFTP utilisé dans le périmètre',
    **{f'3.3.1.{i}': 'EIGRP nommé utilisé' for i in range(4, 8)},
    **{f'3.3.3.{i}': 'RIPv2 utilisé' for i in range(1, 6)},
}


def _matching_interfaces(processes, interfaces, *, ospf=False):
    """Candidates determined by complete IOS network statements, not adjacency state."""
    matches = set()
    for process in processes:
        statements = process.get('network_statements' if ospf else 'networks') or []
        for interface in interfaces:
            if interface.get('admin_enabled') is False:
                continue
            for item in (interface.get('ipv4') or {}).get('addresses') or []:
                try:
                    address = ip_address(item['address'])
                except (ValueError, KeyError, TypeError):
                    continue
                for statement in statements:
                    try:
                        mask = statement.get('wildcard_mask')
                        if mask:
                            network = ip_network(f"{statement['address']}/{mask}", strict=False)
                        elif statement.get('prefix'):
                            network = ip_network(statement['prefix'], strict=False)
                        else:
                            continue
                    except (ValueError, KeyError, TypeError):
                        # IOS network statements use wildcard masks, which are
                        # inverse subnet masks; ip_network cannot parse those.
                        try:
                            wildcard = int(ip_address(statement['wildcard_mask']))
                            net = int(ip_address(statement['address']))
                            if (int(address) & ~wildcard) == (net & ~wildcard):
                                matches.add(interface['name'])
                        except (ValueError, KeyError, TypeError):
                            pass
                        continue
                    if address in network:
                        matches.add(interface['name'])
    return matches


def _scope_for_rule(cid):
    if cid.startswith('3.3.1.'):
        return ('interface' if cid.endswith(('.8', '.9')) else
                'named_process' if cid.endswith(('.4', '.5', '.6', '.7')) else 'global')
    if cid.startswith('3.3.2.'):
        return 'interface' if cid.endswith('.2') else 'process_area'
    if cid == '3.3.4.1':
        return 'bgp_neighbor'
    return 'global'


def _ssh_show_values(raw):
    """Parse only the two operational values; absence never implies compliance."""
    if not isinstance(raw, str):
        return {}
    values = {}
    for key, pattern in (
        ('timeout_seconds', r'Authentication timeout:\s*(\d+)\s*secs?'),
        ('authentication_retries', r'Authentication retries:\s*(\d+)'),
    ):
        match = re.search(pattern, raw, re.IGNORECASE)
        if match:
            values[key] = int(match.group(1))
    return values


def get(doc, *parts):
    value = doc
    for part in parts:
        if not isinstance(value, dict):
            return None
        value = value.get(part)
    return value


def rows(doc, *parts):
    value = get(doc, *parts)
    return value if isinstance(value, list) else []


def verdict(cid, status, reason, paths, **extra):
    return {'cis_id': cid, 'status': status, 'reason': reason, 'ir_paths': paths,
            'benchmark': 'CIS Cisco IOS 15 v4.1.1', **extra}


def flag(cid, val, expected, path, complete, *, rationale=''):
    if val is None:
        return verdict(cid, 'UNKNOWN' if not complete else 'FAIL',
                       'Valeur non observée' + (': ' + rationale if rationale else ''), [path])
    return verdict(cid, 'PASS' if val == expected else 'FAIL',
                   'Valeur explicite observée', [path])


def required(cid, val, path, complete, *, condition=bool, reason=''):
    if val is None or val == []:
        return verdict(cid, 'UNKNOWN' if not complete else 'FAIL',
                       'Preuve requise absente: ' + reason, [path])
    return verdict(cid, 'PASS' if condition(val) else 'FAIL',
                   'Condition ' + ('satisfaite' if condition(val) else 'contredite') + ': ' + reason, [path])


def all_items(cid, items, predicate, path, complete, *, reason='', applicable=True):
    if not applicable:
        return verdict(cid, 'UNKNOWN', 'Applicabilité non démontrée', [path])
    if not items:
        return verdict(cid, 'UNKNOWN' if not complete else 'FAIL',
                       'Aucun objet concerné prouvé: ' + reason, [path])
    values = [predicate(x) for x in items]
    if False in values:
        status = 'FAIL'
    elif None in values:
        status = 'UNKNOWN'
    else:
        status = 'PASS'
    return verdict(cid, status, reason, [path], evaluated=len(items))


def _effective_lines(doc, kind, deps):
    if kind == 'vty':
        return deps['effective_vty']
    if kind == 'console':
        return [x for x in rows(doc, 'system', 'management', 'lines')
                if str(x.get('name', '')).lower().startswith(('console', 'con '))]
    return [x for x in rows(doc, 'system', 'management', 'lines')
            if str(x.get('name', '')).lower().startswith(kind)]


def _timeout(doc, cid, kind, deps, complete, *, require_operational=False):
    path = 'system.management.lines'
    lines = _effective_lines(doc, kind, deps)
    if require_operational and not lines:
        return verdict(cid, 'UNKNOWN', 'show line vty requis en absence de timeout explicite', [path],
                       evidence_required='show line vty')
    if kind in ('aux', 'tty') and not lines:
        return verdict(cid, 'UNKNOWN', f'Présence et paramètres des lignes {kind} non prouvés',
                       [path], evidence_required='show line')
    result = all_items(cid, lines, lambda x: (None if x.get('idle_timeout_seconds') is None else
                                             0 < x['idle_timeout_seconds'] <= 600),
                     path, complete, reason=f'exec-timeout {kind} <=600 secondes')
    if require_operational and result['status'] == 'UNKNOWN':
        result['evidence_required'] = 'show line vty'
    return result


def _first_family(doc, cid, complete, deps, operational=None):
    system = doc['system']
    aaa, mgmt, snmp = system['aaa'], system['management'], system['snmp']
    communities = snmp.get('communities') or []
    users = aaa.get('local_users') or []
    lines = mgmt.get('lines') or []
    interfaces = doc.get('interfaces') or []
    if cid == '1.2.1':
        return all_items(cid, users, lambda x: x.get('privilege_level') == 1 if x.get('privilege_level') is not None else None,
                         'system.aaa.local_users', complete, reason='niveau de privilège local = 1')
    if cid in ('1.2.2', '1.2.11'):
        kind, expected = ('vty', ['ssh']) if cid == '1.2.2' else ('aux', ['none'])
        candidates = _effective_lines(doc, kind, deps)
        if kind == 'aux' and not candidates:
            return verdict(cid, 'UNKNOWN', 'Présence et transport de la ligne AUX non prouvés',
                           ['system.management.lines'], evidence_required='show line')
        def transport_ok(x):
            allowed = x.get('allowed_transports')
            if allowed is None:
                return None
            if cid == '1.2.11':
                # The IR models explicit "transport input none" as [].
                return allowed == [] and x.get('transport_input_removed') is False
            return allowed == expected
        result = all_items(cid, candidates, transport_ok,
                           'system.management.lines', complete, reason=f'transport {kind} = {expected}')
        if cid == '1.2.2':
            # L'explication doit identifier les lignes en défaut : afficher
            # seulement ['ssh'] est trompeur si une autre plage autorise Telnet.
            invalid = [line for line in candidates if transport_ok(line) is False]
            uncertain = [line for line in candidates if transport_ok(line) is None]
            if invalid:
                # Les dépendances effectives développent une plage VTY en
                # entrées individuelles, généralement sans champ "name".
                # Retrouver les plages nommées dans l'IR pour un rapport lisible.
                raw_vty = [
                    line for line in lines
                    if str(line.get('name', '')).lower().startswith('vty ')
                ]
                evidence = [
                    f"{line['name']} : transport autorisé = {line.get('allowed_transports')!r}"
                    for line in raw_vty if transport_ok(line) is False
                ]
                if not evidence:
                    evidence = [
                        f"{len(invalid)} ligne(s) VTY avec transport non conforme "
                        '(plages non identifiables dans l’IR)'
                    ]
                result['reason'] = (
                    'Certaines lignes VTY n’autorisent pas exclusivement SSH : '
                    + '; '.join(evidence)
                )
            elif uncertain and result['status'] == 'UNKNOWN':
                result['reason'] = (
                    'Transport VTY non déterminé pour : '
                    + ', '.join(str(line.get('name', 'VTY non identifiée'))
                                for line in uncertain)
                )
            elif result['status'] == 'PASS':
                result['reason'] = 'Toutes les lignes VTY observées autorisent uniquement SSH'
        if cid == '1.2.2' and not complete and result['status'] == 'PASS':
            # An extract containing only VTY 0..4 does not establish the
            # transport policy of omitted VTY indexes (e.g. 5..15).
            result.update(status='UNKNOWN',
                          reason='VTY observées en SSH, mais couverture de toutes les lignes non démontrée',
                          evidence_required='configuration VTY complète')
        return result
    if cid == '1.2.3':
        if not _effective_lines(doc, 'aux', deps):
            return verdict(cid, 'UNKNOWN', 'Présence et état EXEC de la ligne AUX non prouvés',
                           ['system.management.lines'], evidence_required='show line')
        return all_items(cid, _effective_lines(doc, 'aux', deps),
                         lambda x: None if x.get('exec_enabled') is None else x['exec_enabled'] is False,
                         'system.management.lines', complete, reason='no exec sur AUX')
    if cid == '1.2.4':
        return required(cid, get(doc, 'security', 'acls'), 'security.acls', complete,
                        condition=lambda x: any(a.get('entries') for a in x), reason='ACL de gestion présente; attachement distinct')
    if cid == '1.2.5':
        def vty_acl_status(line):
            status = line['acl']['status']
            if status == 'RESOLVED':
                return True
            if status in ('MISSING', 'NOT_CONFIGURED'):
                # In an extracted fragment, the ACL or its definition may be
                # outside the supplied text. Only a complete config proves FAIL.
                return False if complete else None
            return None
        return all_items(cid, deps['effective_vty'],
                         vty_acl_status,
                         'system.management.lines', complete, reason='VTY access-class résolue')
    if cid in ('1.2.6', '1.2.7', '1.2.8', '1.2.9', '1.2.10'):
        kind = {'1.2.6': 'aux', '1.2.7': 'console', '1.2.8': 'tty', '1.2.9': 'vty', '1.2.10': 'vty'}[cid]
        return _timeout(doc, cid, kind, deps, complete, require_operational=cid == '1.2.10')
    if cid in ('1.3.1', '1.3.2', '1.3.3'):
        kind = {'1.3.1': 'exec', '1.3.2': 'login', '1.3.3': 'motd'}[cid]
        matches = [x for x in system['identity'].get('banners') or [] if x['type'] == kind]
        return required(cid, matches, 'system.identity.banners', complete,
                        condition=lambda x: any(b.get('text_present') is True for b in x), reason=f'banner {kind}')
    if cid == '1.4.1':
        return flag(cid, aaa.get('enable_secret_configured'), True, 'system.aaa.enable_secret_configured', complete)
    if cid == '1.4.2':
        return flag(cid, system['ip_services'].get('password_encryption_service'), True,
                    'system.ip_services.password_encryption_service', complete)
    if cid == '1.4.3':
        return all_items(cid, users, lambda x: (x.get('credential_configured') is True and
                                                str(x.get('credential_type') or '').startswith('secret')),
                         'system.aaa.local_users', complete, reason='username secret pour chaque utilisateur')
    if cid == '1.5.1':
        if snmp.get('enabled') is False:
            return verdict(cid, 'PASS', 'no snmp-server explicite', ['system.snmp.enabled'])
        in_use = (operational or {}).get('snmp_in_use')
        if in_use is True and complete:
            return verdict(cid, 'NOT_APPLICABLE', 'SNMP déclaré nécessaire : désactivation non applicable',
                           ['system.snmp'], applicability_evidence='snmp_in_use=True déclaré par opérateur')
        if in_use is False and (communities or snmp.get('hosts') or snmp.get('groups') or snmp.get('users')):
            return verdict(cid, 'FAIL', 'SNMP actif bien que déclaré inutile',
                           ['system.snmp'], applicability_evidence='snmp_in_use=False déclaré par opérateur')
        if communities or snmp.get('hosts') or snmp.get('groups') or snmp.get('users'):
            return verdict(cid, 'UNKNOWN',
                           'SNMP configuré, mais nécessité métier non déclarée : N/A ou FAIL indéterminé',
                           ['system.snmp.communities', 'system.snmp.hosts'],
                           evidence_required='déclaration SNMP utilisé/non utilisé')
        return verdict(cid, 'UNKNOWN', 'SNMP utilisé/non utilisé et état show snmp community à confirmer',
                       ['system.snmp.enabled'], evidence_required='show snmp community')
    if cid in ('1.5.5', '1.5.6', '1.5.8', '1.5.9', '1.5.10') and snmp.get('enabled') is False:
        return verdict(cid, 'NOT_APPLICABLE' if complete else 'UNKNOWN',
                       ('SNMP explicitement désactivé' if complete else
                        'SNMP désactivé dans un extrait; contexte complet non prouvé'),
                       ['system.snmp.enabled'])
    if cid in ('1.5.2', '1.5.3'):
        weak = 'private' if cid == '1.5.2' else 'public'
        if any(c.get('weak_default_kind') == weak for c in communities):
            return verdict(cid, 'FAIL', f'Communauté par défaut {weak} trouvée', ['system.snmp.communities'])
        # A redacted identifier is not proof that it is different from a
        # default community. Explicitly classified redacted names are safe.
        if any(c.get('identifier_redacted') is True and
               c.get('weak_default_kind') is None and
               c.get('default_name_classification_verified') is not True
               for c in communities):
            return verdict(cid, 'UNKNOWN',
                           'Nom de communauté masqué : absence de classification vérifiable',
                           ['system.snmp.communities'])
        if any(c.get('weak_default_name') and c.get('weak_default_kind') is None for c in communities):
            return verdict(cid, 'UNKNOWN', 'Identifiant masqué sans classification exacte', ['system.snmp.communities'])
        return verdict(cid, 'PASS' if complete else 'UNKNOWN',
                       f'Aucune communauté {weak} observée', ['system.snmp.communities'])
    if cid == '1.5.4':
        if any(c.get('access') == 'rw' for c in communities):
            return verdict(cid, 'FAIL', 'Communauté RW observée', ['system.snmp.communities'])
        return verdict(cid, 'PASS' if complete else 'UNKNOWN', 'Aucune RW démontrée', ['system.snmp.communities'])
    if cid == '1.5.5':
        acl_names = {a['name'] for a in get(doc, 'security', 'acls') or []}
        return all_items(cid, communities, lambda x: None if x.get('access_list') is None and not complete else
                         bool(x.get('access_list') and x['access_list'] in acl_names),
                         'system.snmp.communities', complete, reason='ACL de chaque communauté résolue')
    if cid == '1.5.6':
        acl_names = {a['name'] for a in get(doc, 'security', 'acls') or []}
        return required(cid, communities, 'system.snmp.communities', complete,
                        condition=lambda x: any(c.get('access_list') in acl_names for c in x),
                        reason='ACL SNMP référencée existante')
    if cid == '1.5.7':
        if snmp.get('enabled') is False:
            return verdict(cid, 'NOT_APPLICABLE' if complete else 'UNKNOWN',
                           'SNMP explicitement désactivé' if complete else 'SNMP désactivé dans un extrait partiel',
                           ['system.snmp.enabled'])
        return required(cid, snmp.get('hosts'), 'system.snmp.hosts', complete, reason='snmp-server host')
    if cid == '1.5.8':
        return flag(cid, snmp.get('snmp_traps_enabled'), True, 'system.snmp.snmp_traps_enabled', complete)
    if cid == '1.5.9':
        if not snmp.get('groups'):
            return verdict(cid, 'NOT_APPLICABLE' if complete else 'UNKNOWN',
                           'Aucun groupe SNMPv3 déclaré', ['system.snmp.groups'])
        return all_items(cid, snmp.get('groups') or [], lambda x: x.get('security_level') == 'priv',
                         'system.snmp.groups', complete, reason='group v3 priv')
    if cid == '1.5.10':
        if not snmp.get('users'):
            return verdict(cid, 'NOT_APPLICABLE' if complete else 'UNKNOWN',
                           'Aucun utilisateur SNMPv3 déclaré', ['system.snmp.users'])
        acceptable = lambda x: ('aes' in str(x.get('privacy_algorithm') or '').lower() and
                                not any(q in str(x.get('privacy_algorithm') or '').lower() for q in ('des', 'aes-64')))
        return all_items(cid, snmp.get('users') or [], lambda x: (None if x.get('privacy_algorithm') is None else acceptable(x)),
                         'system.snmp.users', complete, reason='SNMPv3 AES >= 128; groupe à résoudre')
    raise KeyError('Contrôle famille 1 non pris en charge: ' + cid)


def _ip_address(text):
    try:
        ip_address(str(text))
        return True
    except ValueError:
        return False


def _second_family(doc, cid, complete, operational=None):
    system = doc['system']
    ssh = system['management']['ssh']
    services = system['ip_services']
    identity = system['identity']
    if cid in ('2.1.1.1.1', '2.1.1.1.2'):
        key = 'hostname' if cid.endswith('.1') else 'domain_name'
        return required(cid, identity.get(key), 'system.identity.' + key, complete,
                        condition=lambda x: bool(str(x).strip()), reason=key)
    if cid == '2.1.1.1.3':
        modulus = ssh.get('rsa_modulus_bits')
        operational_modulus = (operational or {}).get('rsa_modulus_bits')
        if modulus is not None and operational_modulus is not None and modulus != operational_modulus:
            return verdict(cid, 'UNKNOWN', 'Taille RSA contradictoire entre configuration et inventaire des clés',
                           ['system.management.ssh.rsa_modulus_bits'], evidence_required='show crypto key mypubkey rsa')
        effective = operational_modulus if operational_modulus is not None else modulus
        if effective is None:
            return verdict(cid, 'UNKNOWN', 'Taille RSA non attestée par les clés réellement installées',
                           ['system.management.ssh.rsa_modulus_bits'], evidence_required='show crypto key mypubkey rsa')
        return verdict(cid, 'PASS' if effective >= 2048 else 'FAIL', f'Clé RSA {effective} bits',
                       ['system.management.ssh.rsa_modulus_bits'],
                       evidence_origin=('OPERATIONAL' if (operational or {}).get('rsa_evidence_source')
                                        else 'OPERATOR_DECLARATION' if operational_modulus is not None
                                        else 'EXPLICIT_CONFIG'))
    if cid in ('2.1.1.1.4', '2.1.1.1.5'):
        key = 'timeout_seconds' if cid.endswith('.4') else 'authentication_retries'
        show = _ssh_show_values((operational or {}).get('show_ip_ssh'))
        configured = ssh.get(key)
        observed = show.get(key)
        if observed is not None and configured is not None and observed != configured:
            return verdict(cid, 'UNKNOWN', 'Contradiction running-config / show ip ssh',
                           ['system.management.ssh.' + key], evidence_required='reconcile show ip ssh',
                           evidence_origin='CONFLICT')
        value = observed if observed is not None else configured
        if value is None:
            return verdict(cid, 'UNKNOWN', 'Paramètre SSH non observé',
                           ['system.management.ssh.' + key], evidence_required='show ip ssh')
        limit = 60 if key == 'timeout_seconds' else 3
        return verdict(cid, 'PASS' if 0 < value <= limit else 'FAIL',
                       f'{key}={value}, limite CIS de référence={limit}',
                       ['system.management.ssh.' + key],
                       evidence_origin='OPERATIONAL' if observed is not None else 'EXPLICIT_CONFIG',
                       evidence_required=None if observed is not None else 'show ip ssh (confirmation optionnelle)')
    if cid == '2.1.1.2':
        if ssh.get('version_setting') == 'removed':
            return verdict(cid, 'UNKNOWN', 'Retrait ip ssh version: valeur effective non inférable', ['system.management.ssh.version'])
        return required(cid, ssh.get('version'), 'system.management.ssh.version', complete,
                        condition=lambda x: x == 2, reason='SSHv2')
    toggles = {
        '2.1.2': ('cdp_global_enabled', False),
        '2.1.3': ('bootp_server_enabled', False),
        '2.1.4': ('dhcp_service_enabled', False),
        '2.1.5': ('identd_enabled', False),
        '2.1.6': ('tcp_keepalives_in_enabled', True),
        '2.1.7': ('tcp_keepalives_out_enabled', True),
        '2.1.8': ('pad_service_enabled', False),
    }
    if cid in toggles:
        name, expected = toggles[cid]
        if services.get(name) is None and complete and str(get(doc, 'device', 'software_version') or '').startswith('15'):
            default = IOS15_DEFAULTS.get(name)
            if default:
                actual, source = default
                if actual != expected:
                    return verdict(cid, 'FAIL', 'Valeur par défaut IOS 15 contraire au contrôle',
                                   ['system.ip_services.' + name], evidence_origin='DOCUMENTED_DEFAULT',
                                   default_reference=source)
                if cid == '2.1.5':
                    # CIS 4.1.1 explicitly documents identd as disabled by
                    # default and audits absence of the enabled command.
                    return verdict(cid, 'PASS', 'identd désactivé par défaut selon CIS IOS 15 v4.1.1',
                                   ['system.ip_services.' + name], evidence_origin='DOCUMENTED_DEFAULT',
                                   default_reference=source)
                return verdict(cid, 'UNKNOWN', 'Valeur par défaut conforme, commande explicite non prouvée',
                               ['system.ip_services.' + name], evidence_origin='DOCUMENTED_DEFAULT',
                               default_reference=source)
        if services.get(name) is None and name not in IOS15_DEFAULTS:
            return verdict(cid, 'UNKNOWN', 'Aucun état explicite ni défaut IOS 15 vérifié',
                           ['system.ip_services.' + name])
        return flag(cid, services.get(name), expected, 'system.ip_services.' + name, complete)
    logging = system['logging']
    if cid == '2.2.1':
        if logging.get('enabled') is None:
            return verdict(cid, 'UNKNOWN', 'logging on absent : état IOS effectif non prouvé',
                           ['system.logging.enabled'], evidence_required='show logging')
        return flag(cid, logging.get('enabled'), True, 'system.logging.enabled', complete)
    if cid == '2.2.2':
        if logging.get('buffered_enabled') is False:
            return verdict(cid, 'FAIL', 'logging buffered désactivé', ['system.logging.buffered_enabled'])
        if logging.get('buffered_enabled') is True and logging.get('buffer_size_bytes') is not None:
            return verdict(cid, 'PASS', 'Tampon activé et taille observée', ['system.logging.buffer_size_bytes'])
        return verdict(cid, 'UNKNOWN', 'Taille tampon implicite ou inconnue', ['system.logging.buffer_size_bytes'])
    severities = {'emergencies': 0, 'alerts': 1, 'critical': 2, 'errors': 3,
                  'warnings': 4, 'notifications': 5, 'informational': 6, 'debugging': 7}
    if cid in ('2.2.3', '2.2.5'):
        key, threshold, compare = ('console_severity', 2, lambda v: v <= 2) if cid == '2.2.3' else (
            'trap_severity', 6, lambda v: v >= 6)
        raw = logging.get(key)
        if raw is None:
            return required(cid, None, 'system.logging.' + key, complete, reason='Sévérité syslog')
        rank = severities.get(str(raw).lower())
        return verdict(cid, 'UNKNOWN' if rank is None else 'PASS' if compare(rank) else 'FAIL',
                       'Sévérité syslog ' + str(raw), ['system.logging.' + key])
    if cid == '2.2.4':
        return required(cid, logging.get('destinations'), 'system.logging.destinations', complete,
                        condition=lambda x: any(_ip_address(d.get('address')) for d in x),
                        reason='Au moins un logging host IP')
    if cid == '2.2.6':
        return required(cid, logging.get('timestamps'), 'system.logging.timestamps', complete,
                        condition=lambda x: any(t.get('category') == 'debug' and t.get('format') == 'datetime' for t in x),
                        reason='service timestamps debug datetime')
    interfaces = {i['name'] for i in doc.get('interfaces') or []}
    if cid == '2.2.7':
        source = logging.get('source_interface')
        return required(cid, source, 'system.logging.source_interface', complete,
                        condition=lambda x: x in interfaces, reason='source-interface logging résolue')
    ntp = system['ntp']
    keys = {k.get('key_id') for k in ntp.get('authentication_keys') or []}
    if cid == '2.3.1.1':
        return flag(cid, ntp.get('authentication_enabled'), True, 'system.ntp.authentication_enabled', complete)
    if cid == '2.3.1.2':
        return required(cid, ntp.get('authentication_keys'), 'system.ntp.authentication_keys', complete,
                        condition=lambda x: any(k.get('secret_configured') is True for k in x),
                        reason='Clé NTP sans exposition du secret')
    if cid == '2.3.1.3':
        return required(cid, ntp.get('trusted_key_ids'), 'system.ntp.trusted_key_ids', complete,
                        condition=lambda x: any(k in keys for k in x), reason='trusted-key existante')
    if cid == '2.3.1.4':
        return all_items(cid, ntp.get('servers') or [],
                         lambda x: (None if x.get('authentication_key_id') is None and not complete else
                                    x.get('authentication_key_id') in keys),
                         'system.ntp.servers', complete, reason='NTP serveur avec clé référencée')
    if cid == '2.3.2':
        return required(cid, ntp.get('servers'), 'system.ntp.servers', complete,
                        condition=lambda x: any(_ip_address(s.get('address')) for s in x),
                        reason='Serveur NTP IP déclaré')
    loopbacks = [i for i in doc.get('interfaces') or [] if i.get('kind') == 'loopback']
    addressed_loops = [i for i in loopbacks if get(i, 'ipv4', 'addresses')]
    if cid == '2.4.1':
        return required(cid, addressed_loops, 'interfaces', complete,
                        reason='Au moins une Loopback IPv4 adressée; le benchmark ne prouve pas exactement une')
    if cid == '2.4.2':
        aaa = system['aaa']
        sources = [aaa.get('radius_source_interface'), aaa.get('tacacs_source_interface')]
        if not any(sources) and not (aaa.get('servers') or aaa.get('server_groups')):
            return verdict(cid, 'NOT_APPLICABLE' if complete else 'UNKNOWN',
                           ('Aucun serveur AAA RADIUS/TACACS+ déclaré' if complete else
                            'Utilisation d’AAA distant indéterminée dans cet extrait'),
                           ['system.aaa.servers', 'system.aaa.server_groups'])
        return required(cid, [s for s in sources if s], 'system.aaa.radius_source_interface', complete,
                        condition=lambda x: all(s in interfaces for s in x),
                        reason='Source interface AAA existante')
    if cid in ('2.4.3', '2.4.4'):
        source = ntp.get('source_interface') if cid == '2.4.3' else get(system, 'file_transfer', 'tftp', 'source_interface')
        if cid == '2.4.4' and not source:
            usage = (operational or {}).get('tftp_in_use')
            if usage is False and complete:
                return verdict(cid, 'NOT_APPLICABLE', 'TFTP déclaré inutilisé',
                               ['system.file_transfer.tftp'], applicability_evidence='tftp_in_use=False déclaré par opérateur')
            if usage is None:
                return verdict(cid, 'UNKNOWN', 'Usage TFTP non démontré ; absence de source-interface seule insuffisante',
                               ['system.file_transfer.tftp'], evidence_required='déclaration de l’usage TFTP')
        return required(cid, source, 'system.ntp.source_interface' if cid == '2.4.3' else
                        'system.file_transfer.tftp.source_interface', complete,
                        condition=lambda x: x in {i['name'] for i in loopbacks}, reason='Source interface Loopback')
    raise KeyError('Contrôle famille 2 non pris en charge: ' + cid)


def _third_family(doc, cid, complete, operational=None):
    routing = doc['routing']
    interfaces = doc.get('interfaces') or []
    chains = routing.get('key_chains') or []
    chain_names = {c['name'] for c in chains}
    if cid == '3.1.1':
        return flag(cid, get(doc, 'system', 'ip_services', 'source_routing'), False,
                    'system.ip_services.source_routing', complete)
    if cid == '3.1.3':
        if any(i.get('kind') == 'tunnel' for i in interfaces):
            return verdict(cid, 'FAIL', 'Interface Tunnel détectée', ['interfaces'])
        if complete:
            return verdict(cid, 'PASS', 'Aucune interface Tunnel dans la configuration complète déclarée',
                           ['interfaces'], evidence_origin='ABSENCE_IN_COMPLETE_CONFIG')
        return verdict(cid, 'UNKNOWN', 'Absence Tunnel à confirmer avec show ip int brief',
                       ['interfaces'], evidence_required='show ip int brief')
    if cid == '3.1.4':
        scoped = (operational or {}).get('urpf_interfaces')
        if scoped is not None:
            by_name = {i['name']: i for i in interfaces}
            missing = [name for name in scoped if name not in by_name]
            if missing:
                return verdict(cid, 'UNKNOWN', 'Interface déclarée dans le périmètre uRPF absente de l’IR',
                               ['interfaces'], evidence_required='configuration complète des interfaces',
                               evaluated_interfaces=scoped, evidence_origin='SCOPE_CONFLICT')
            values = [by_name[name].get('urpf_enabled') for name in scoped]
            if False in values or (complete and None in values):
                status = 'FAIL'
            elif None in values:
                status = 'UNKNOWN'
            else:
                status = 'PASS'
            return verdict(cid, status, 'uRPF évalué sur les interfaces explicitement déclarées dans le périmètre',
                           ['interfaces'], evaluated_interfaces=scoped,
                           evidence_origin='DECLARED_SCOPE_AND_STATIC_IR',
                           applicability_evidence='urpf_interfaces déclaré par le demandeur')
        return all_items(cid, interfaces, lambda x: (None if x.get('urpf_enabled') is None else
                                                      x.get('urpf_enabled') is True),
                         'interfaces', complete, reason='uRPF sur interfaces applicables; portée externe à confirmer')
    eigrp = routing.get('eigrp') or []
    named = [p for p in eigrp if p.get('mode') == 'named']
    if cid in ('3.3.1.4', '3.3.1.5', '3.3.1.6', '3.3.1.7') and not named:
        return verdict(cid, 'NOT_APPLICABLE' if complete else 'UNKNOWN',
                       ('EIGRP nommé absent : seule la variante classique est déclarée'
                        if complete else 'La variante EIGRP nommée peut manquer dans cet extrait'),
                       ['routing.eigrp'])
    classic = routing.get('eigrp_interfaces') or []
    ospf = routing.get('ospf') or []
    # RIP interface authentication can be attached to a declared RIP process or
    # address family. Only orphan interfaces use the top-level fallback list.
    rip_interfaces = [x for x in routing.get('interface_authentication') or []
                      if x.get('protocol') == 'rip']
    for process in routing.get('rip') or []:
        rip_interfaces.extend(process.get('interface_settings') or [])
        for family in process.get('address_families') or []:
            rip_interfaces.extend(family.get('interface_settings') or [])
    ospf_interfaces = [x for x in routing.get('interface_authentication') or [] if x.get('protocol') == 'ospf']
    # Authentication requirements are conditional on the relevant routing
    # protocol being used. A complete configuration can establish absence;
    # an excerpt cannot. Keep the original checks below for active protocols.
    protocol = ('eigrp' if cid.startswith('3.3.1.') else
                'ospf' if cid.startswith('3.3.2.') else
                'rip' if cid.startswith('3.3.3.') else
                'bgp' if cid.startswith('3.3.4.') else None)
    if protocol:
        active = {
            'eigrp': bool(eigrp or classic),
            'ospf': bool(ospf or ospf_interfaces),
            'rip': bool(routing.get('rip') or rip_interfaces),
            'bgp': bool(routing.get('bgp')),
        }[protocol]
        if not active:
            return verdict(cid, 'NOT_APPLICABLE' if complete else 'UNKNOWN',
                           ('Protocole ' + protocol.upper() + ' absent de la configuration complète'
                            if complete else 'Présence du protocole ' + protocol.upper() +
                            ' indéterminée dans cet extrait'),
                           ['routing.' + protocol])
    if cid in ('3.3.1.1', '3.3.3.1'):
        return required(cid, chains, 'routing.key_chains', complete, reason='key chain définie; usage par protocole à confirmer')
    if cid in ('3.3.1.2', '3.3.3.2'):
        return required(cid, chains, 'routing.key_chains', complete,
                        condition=lambda x: any(c.get('keys') for c in x), reason='key id défini')
    if cid in ('3.3.1.3', '3.3.3.3'):
        return required(cid, chains, 'routing.key_chains', complete,
                        condition=lambda x: any(k.get('secret_configured') is True for c in x for k in c.get('keys') or []),
                        reason='key-string configuré; secret jamais affiché')
    if cid == '3.3.1.4':
        return required(cid, named, 'routing.eigrp', complete,
                        condition=lambda x: any(af.get('afi') == 'ipv4' and af.get('autonomous_system') is not None
                                                for p in x for af in p.get('address_families') or []),
                        reason='EIGRP nommé ipv4 autonomous-system')
    named_settings = [s for p in named for af in p.get('address_families') or []
                      for s in af.get('interface_settings') or []]
    if cid == '3.3.1.5':
        return required(cid, named_settings, 'routing.eigrp', complete,
                        condition=lambda x: any(s.get('interface') == 'default' for s in x),
                        reason='af-interface default sans interface inventée')
    if cid in ('3.3.1.6', '3.3.1.7'):
        key = 'key_chain_reference' if cid.endswith('.6') else 'method'
        check = (lambda a: a.get(key) in chain_names) if cid.endswith('.6') else (
            lambda a: a.get('method') == 'md5')
        return all_items(cid, named_settings,
                         lambda x: (None if not x.get('authentication') else check(x['authentication'])),
                         'routing.eigrp', complete, reason='Authentification EIGRP nommé ' + key)
    if cid in ('3.3.1.8', '3.3.1.9'):
        if not classic:
            candidates = _matching_interfaces([p for p in eigrp if p.get('mode') == 'classic'], interfaces)
            if complete and candidates:
                return verdict(cid, 'FAIL', 'Interfaces EIGRP déduites des réseaux, sans authentification déclarée',
                               ['routing.eigrp', 'interfaces'], evaluated_interfaces=sorted(candidates),
                               evidence_origin='ABSENCE_IN_COMPLETE_CONFIG')
            return verdict(cid, 'UNKNOWN', 'Interfaces EIGRP classique non identifiées dans les preuves IR',
                           ['routing.eigrp_interfaces'], evidence_required='show ip eigrp interfaces')
        check = (lambda a: a.get('key_chain_reference') in chain_names) if cid.endswith('.8') else (
            lambda a: a.get('method') == 'md5')
        return all_items(cid, classic,
                         lambda x: (None if not x.get('authentication') else check(x['authentication'])),
                         'routing.eigrp_interfaces', complete, reason='Authentification EIGRP classique')
    if cid == '3.3.2.1':
        areas = [a for p in ospf for a in p.get('areas') or []]
        return all_items(cid, areas,
                         lambda x: (None if not x.get('authentication') else
                                    x['authentication'].get('method') == 'message_digest'),
                         'routing.ospf', complete, reason='OSPF area authentication message-digest')
    if cid == '3.3.2.2':
        if not ospf_interfaces:
            candidates = _matching_interfaces(ospf, interfaces, ospf=True)
            # Passive OSPF interfaces do not establish adjacencies; restrict to
            # explicitly non-passive interfaces when passive-default is set.
            active = set()
            for process in ospf:
                if process.get('passive_default') is True:
                    active.update(process.get('non_passive_interfaces') or [])
                else:
                    active.update(candidates)
            active &= candidates
            if complete and active:
                return verdict(cid, 'FAIL', 'Interfaces OSPF non passives identifiées sans clé MD5',
                               ['routing.ospf', 'interfaces'], evaluated_interfaces=sorted(active),
                               evidence_origin='ABSENCE_IN_COMPLETE_CONFIG')
            return verdict(cid, 'UNKNOWN', 'Interfaces OSPF concernées non prouvées',
                           ['routing.interface_authentication'], evidence_required='show ip ospf interface')
        return all_items(cid, ospf_interfaces,
                         lambda x: (None if not x.get('authentication') else
                                    any(k.get('kind') == 'message_digest' and
                                        k.get('algorithm', '').lower() == 'md5' and
                                        k.get('secret_configured') is True
                                        for k in x['authentication'].get('keys') or [])),
                         'routing.interface_authentication', complete, reason='OSPF interface digest-key MD5')
    if cid in ('3.3.3.4', '3.3.3.5'):
        def check(a):
            if cid.endswith('.4'):
                if a.get('key_chain_setting') == 'removed':
                    return False
                reference = a.get('key_chain_reference')
                if not reference:
                    return None if not complete else False
                if reference not in chain_names:
                    return None if not complete else False
                return True
            if a.get('mode_setting') == 'removed':
                return False
            method = a.get('method')
            algorithm = (a.get('algorithm') or a.get('native_method') or '').lower()
            if method is None and not algorithm:
                return None if not complete else False
            return method == 'message_digest' and algorithm == 'md5'
        return all_items(cid, rip_interfaces,
                         lambda x: (None if not x.get('authentication') and not complete else
                                    False if not x.get('authentication') else check(x['authentication'])),
                         'routing.rip.interface_settings / routing.interface_authentication',
                         complete, reason='Authentification RIP key-chain / MD5')
    if cid == '3.3.4.1':
        peers = [n for process in routing.get('bgp') or [] for n in process.get('neighbors') or []]
        groups = {g['name']: g for p in routing.get('bgp') or [] for g in p.get('peer_groups') or []}
        def authorized(peer):
            auth = peer.get('authentication') or {}
            if auth.get('local_setting') == 'removed':
                return False
            if auth.get('secret_configured') is True:
                return True
            group = groups.get(peer.get('inherited_group'))
            if group:
                inherited = group.get('authentication') or {}
                if inherited.get('secret_configured') is True:
                    return True
                if inherited.get('local_setting') == 'removed':
                    return False
            # No direct or inherited password: absence is conclusive only for
            # a full configuration; a partial extract may omit peer-group data.
            return None if not complete else False
        result = all_items(cid, peers, authorized, 'routing.bgp', complete,
                           reason='Authentification BGP directe ou héritée évaluée')
        if result['status'] == 'FAIL':
            missing = [str(peer.get('peer') or 'voisin non nommé')
                       for peer in peers if authorized(peer) is False]
            result['reason'] = ('Authentification BGP non démontrée pour le(s) voisin(s) : '
                                + ', '.join(missing)
                                + '. Aucun mot de passe direct ou hérité valide n’est établi.')
        elif result['status'] == 'UNKNOWN':
            result['reason'] = ('Authentification BGP non concluante : la configuration partielle '
                                'ne permet pas de confirmer les mots de passe directs ou hérités.')
        return result
    raise KeyError('Contrôle famille 3 non pris en charge: ' + cid)


def evaluate_cis90(ir: RouterContractV1 | dict, *, partial_config=True, profile='all',
                   operational_evidence=None) -> dict:
    """Retourne 87 entrées automatisées et 3 entrées manuelles séparées."""
    document = (ir.model_dump(mode='json') if isinstance(ir, RouterContractV1) else
                RouterContractV1.model_validate(deepcopy(ir)).model_dump(mode='json'))
    operational_evidence = normalize_evidence(operational_evidence)
    complete = not partial_config
    dependency_report = analyze_management(document, partial_config=partial_config)
    findings = list(evaluate_aaa(document, partial_config=partial_config))
    # An exhaustive running-config does not enumerate hardware TTY lines that
    # exist but retain defaults. Their existence cannot be inferred from an
    # omitted line stanza even in complete configuration mode.
    if not _effective_lines(document, 'tty', dependency_report):
        for item in findings:
            if item['cis_id'] == '1.1.5':
                item.update(status='UNKNOWN',
                            reason='Présence et authentification des lignes TTY non établies',
                            evidence_required='show line')
    ids_family1 = ('1.2.' + str(i) for i in range(1, 12))
    ids_family1 = list(ids_family1) + ['1.3.' + str(i) for i in range(1, 4)] + [
        '1.4.' + str(i) for i in range(1, 4)] + ['1.5.' + str(i) for i in range(1, 11)]
    ids_family2 = ['2.1.1.1.' + str(i) for i in range(1, 6)] + ['2.1.1.2'] + [
        '2.1.' + str(i) for i in range(2, 9)] + ['2.2.' + str(i) for i in range(1, 8)] + [
        '2.3.1.' + str(i) for i in range(1, 5)] + ['2.3.2'] + ['2.4.' + str(i) for i in range(1, 5)]
    ids_family3 = ['3.1.1', '3.1.3', '3.1.4'] + [
        '3.3.1.' + str(i) for i in range(1, 10)] + [
        '3.3.2.' + str(i) for i in range(1, 3)] + [
        '3.3.3.' + str(i) for i in range(1, 6)] + ['3.3.4.1']
    findings.extend(_first_family(document, cid, complete, dependency_report, operational_evidence) for cid in ids_family1)
    findings.extend(_second_family(document, cid, complete, operational_evidence) for cid in ids_family2)
    findings.extend(_third_family(document, cid, complete, operational_evidence) for cid in ids_family3)
    # A signed-off operational line inventory may establish non-applicability
    # of physically absent AUX/TTY lines. It never proves the configuration of
    # lines which actually exist, and cannot contradict explicit IR stanzas.
    inventory = operational_evidence.get('line_inventory')
    if inventory and complete:
        for kind, key, affected in (
            ('aux', 'aux_present', {'1.2.3', '1.2.6', '1.2.11'}),
            ('tty', 'tty_present', {'1.1.5', '1.2.8'}),
        ):
            if inventory[key] is False and not _effective_lines(document, kind, dependency_report):
                for item in findings:
                    if item['cis_id'] in affected:
                        item.update(status='NOT_APPLICABLE',
                                    reason=f'Inventaire opérationnel validé : aucune ligne {kind.upper()}',
                                    ir_paths=['system.management.lines'],
                                    evidence_origin='OPERATIONAL',
                                    applicability_evidence='line_inventory: operator_verified_show_line')
    assert len(findings) == 87 and len({f['cis_id'] for f in findings}) == 87, 'CIS90 coverage mismatch'
    if profile not in ('all', 'level1', 'level2'):
        raise ValueError('profile doit être all, level1 ou level2')
    # Classement confirmé dans le benchmark v4.1.1; les autres profils
    # doivent encore être vérifiés règle par règle avant tout score officiel.
    confirmed_level2 = {'1.1.7', '1.1.8', '1.1.9', '1.1.10', '1.1.11'}
    for item in findings:
        item['control_scope'] = _scope_for_rule(item['cis_id'])
        if item['status'] == 'UNKNOWN':
            explanation, missing = STATIC_UNKNOWN_GUIDANCE.get(
                item['cis_id'],
                ('La configuration fournie ne contient pas une preuve suffisante pour conclure.',
                 'Preuve ou contexte requis par la règle CIS'))
            item['static_limitation'] = explanation
            item['missing_information'] = missing
            # Give every indeterminate result an actionable proof request,
            # including UNKNOWN findings returned by the separate AAA engine.
            if not str(item.get('reason') or '').strip():
                item['reason'] = explanation
            if not str(item.get('evidence_required') or '').strip():
                item['evidence_required'] = missing
            item['static_only'] = True
        if item['status'] == 'NOT_APPLICABLE':
            item['applicability_condition'] = APPLICABILITY_CONDITIONS.get(
                item['cis_id'], 'Protocole ou fonctionnalité requis par cette recommandation')
            item.setdefault('applicability_evidence', item.get('reason'))
            item['completeness_evidence'] = ('Déclaration explicite du demandeur : configuration complète'
                                             if complete else 'Configuration partielle')
            item['completeness_verified'] = False
        if 'evidence_origin' not in item:
            if item.get('evidence_required') and item['status'] == 'UNKNOWN':
                item['evidence_origin'] = 'OPERATIONAL_REQUIRED'
            elif item['status'] == 'NOT_APPLICABLE':
                item['evidence_origin'] = 'APPLICABILITY'
            elif item['status'] == 'UNKNOWN':
                item['evidence_origin'] = 'UNRESOLVED'
            elif item['status'] == 'FAIL' and complete and (
                    'absente' in item.get('reason', '') or 'non observée' in item.get('reason', '')
                    or 'Aucun' in item.get('reason', '')):
                item['evidence_origin'] = 'ABSENCE_IN_COMPLETE_CONFIG'
            else:
                item['evidence_origin'] = 'STATIC_IR'
        level = 2 if item['cis_id'] in confirmed_level2 else None
        item['cis_profile_level'] = level
        item['profile_scope'] = ('OUT_OF_SCOPE' if profile == 'level1' and level == 2 else
                                 'IN_SCOPE' if profile in ('all', 'level2') or level == 1 else
                                 'PENDING_NORMATIVE_CLASSIFICATION')
    return {'schema': '6nlg.cis90.audit.v1', 'benchmark': 'CIS Cisco IOS 15 v4.1.1',
            'complete_config': complete,
            'configuration_scope': 'COMPLETE' if complete else 'PARTIAL',
            'scope_basis': 'explicit_caller_declaration',
            'scope_warning': ('La complétude est déclarée, non vérifiable à partir du seul texte.'
                              if complete else 'Extrait partiel : les absences ne prouvent pas une non-applicabilité.'),
            'profile': profile,
            'profile_classification_complete': False, 'automated': findings,
            'manual': [{'cis_id': i, 'status': 'MANUAL_REVIEW_REQUIRED'} for i in MANUAL_IDS],
            'counts': {status: sum(x['status'] == status for x in findings)
                       for status in ('PASS', 'FAIL', 'UNKNOWN', 'NOT_APPLICABLE')},
            'warnings': ['Audit statique : une information non démontrable dans le fichier reste UNKNOWN.',
                         'La complétude déclarée du fichier ne prouve ni l’inventaire physique ni le contexte métier.']}
