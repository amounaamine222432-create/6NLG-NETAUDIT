"""Synthèses HTML sans secrets du nouveau parsing TTP et du contrat IR V1."""
from __future__ import annotations

from collections import Counter
import re


def _items(value):
    return value if isinstance(value, list) else []


def _obj(value):
    return value if isinstance(value, dict) else {}


def _value(value):
    return str(value) if value is not None else 'Non observé'


def _address(interface):
    addresses = _items(_obj(interface.get('ipv4')).get('addresses'))
    return ', '.join(f"{a.get('address')}/{a.get('prefix_length')}" for a in addresses
                     if isinstance(a, dict) and a.get('address') and a.get('prefix_length') is not None) or 'Non observée'


def overview(ir: dict, parsing: dict) -> dict:
    """Liste blanche de champs IR destinés à la présentation (jamais de secrets)."""
    system = _obj(ir.get('system'))
    routing = _obj(ir.get('routing'))
    security = _obj(ir.get('security'))
    management = _obj(system.get('management'))
    identity = _obj(system.get('identity'))
    snmp, ntp, logging = (_obj(system.get(k)) for k in ('snmp', 'ntp', 'logging'))
    interfaces = _items(ir.get('interfaces'))
    lines = _items(management.get('lines'))
    protocols = ('static_routes', 'eigrp', 'ospf', 'rip', 'bgp', 'isis')
    routing_rows = [{'name': name.upper().replace('_', ' '), 'count': len(_items(routing.get(name)))}
                    for name in protocols]
    features = []
    for name, number in [('Interfaces', len(interfaces)), ('ACL', len(_items(security.get('acls')))),
                         ('NAT', len(_items(_obj(ir.get('nat')).get('rules')))),
                         ('SNMP', len(_items(snmp.get('communities'))) + len(_items(snmp.get('users')))),
                         ('NTP', len(_items(ntp.get('servers'))))]:
        if number:
            features.append(name)
    features.extend(x['name'] for x in routing_rows if x['count'])
    return {
        'hostname': identity.get('hostname') or 'Équipement non identifié',
        'vendor': _value(_obj(ir.get('device')).get('vendor')),
        'version': _value(_obj(ir.get('device')).get('software_version')),
        'interfaces': [{'name': x.get('name', '?'), 'description': x.get('description') or '—',
                        'address': _address(x), 'admin': ('Activée' if x.get('admin_enabled') is True else
                                                         'Désactivée' if x.get('admin_enabled') is False else 'Inconnue'),
                        'vrf': x.get('vrf') or '—', 'kind': x.get('kind') or '—'} for x in interfaces if isinstance(x, dict)],
        'routing': routing_rows,
        'lines': [{'name': x.get('name', '?'),
                   'transports': ('Implicite / non démontré' if x.get('transport_input_removed') else
                                  ', '.join(x['allowed_transports']) if x.get('allowed_transports') else
                                  'Aucun (explicite)' if x.get('allowed_transports') == [] else 'Inconnu'),
                   'timeout': x.get('idle_timeout_seconds') if x.get('idle_timeout_seconds') is not None else 'Inconnu',
                   'auth': _obj(x.get('authentication')).get('method') or 'Inconnue'}
                  for x in lines if isinstance(x, dict)],
        'services': [
            {'name': 'SSH', 'value': f"Version {_value(_obj(management.get('ssh')).get('version'))}"},
            {'name': 'AAA', 'value': _value(_obj(system.get('aaa')).get('enabled'))},
            {'name': 'SNMP', 'value': f"{len(_items(snmp.get('communities')))} communautés · {len(_items(snmp.get('users')))} utilisateurs v3"},
            {'name': 'NTP', 'value': f"{len(_items(ntp.get('servers')))} serveur(s)"},
            {'name': 'Syslog', 'value': _value(logging.get('enabled'))},
        ],
        'acls': [{'name': x.get('name', '?'), 'family': x.get('family', '—'),
                  'entries': len(_items(x.get('entries')))} for x in _items(security.get('acls')) if isinstance(x, dict)],
        'nat_count': len(_items(_obj(ir.get('nat')).get('rules'))),
        'features': features,
        'record_count': parsing.get('record_count', 0),
        'unmatched_count': parsing.get('unmatched_count', 0),
    }


def parsing_overview(parsing: dict) -> dict:
    records = [r for r in _items(parsing.get('records')) if isinstance(r, dict)]
    families = Counter(str(r.get('family') or 'Non classée') for r in records)
    return {'families': [{'name': name, 'count': count} for name, count in sorted(families.items())],
            'rules': [{'name': rule, 'count': count} for rule, count in
                      Counter(str(r.get('rule') or '?') for r in records).most_common(25)],
            'unmatched': [{'line': row.get('line'), 'family': row.get('family') or '—'}
                          for row in _items(parsing.get('unmatched_lines')) if isinstance(row, dict)],
            'ambiguous': list(_items(parsing.get('ambiguous_lines'))),
            'records': len(records)}


_SENSITIVE = re.compile(
    r'\b(secret|password|community|key-string|authentication-key|private-key|pre-shared-key)\b'
    r'|\b(snmp-server|radius-server|tacacs-server|username|crypto)\b', re.IGNORECASE)


def commands_by_section(parsing: dict, redacted_source: str) -> dict:
    """Relie des lignes CLI reconnues aux sections, sans présenter de secrets.

    L'inventaire TTP fournit les numéros de ligne; le texte source est celui
    déjà expurgé par les redactors et subit un second filtrage conservateur.
    """
    lines = redacted_source.splitlines()
    groups = {name: [] for name in ('identity', 'interfaces', 'routing', 'vty',
                                   'services', 'acls', 'nat')}
    for record in _items(parsing.get('records')):
        if not isinstance(record, dict):
            continue
        number = record.get('line')
        if not isinstance(number, int) or number < 1 or number > len(lines):
            continue
        rule = str(record.get('rule') or '').lower()
        raw = lines[number - 1].strip()
        if not raw:
            continue
        if rule.startswith(('if_', 'advanced_interface')):
            section = 'interfaces'
        elif rule.startswith(('eigrp_', 'ospf_', 'bgp_', 'rip_', 'catalogue_rip',
                              'static_', 'auth_key_', 'routing_')):
            section = 'routing'
        elif rule.startswith(('acl_', 'policies_acl')) or raw.lower().startswith(('access-list', 'ip access-list', 'ipv6 access-list')):
            section = 'acls'
        elif 'nat' in rule or raw.lower().startswith('ip nat '):
            section = 'nat'
        elif rule.startswith('services_line') or any(word in rule for word in
                  ('transport', 'timeout', 'access_class', 'login_plain', 'login_', 'line_preferred')):
            section = 'vty'
        elif any(word in rule for word in ('hostname', 'domain_name', 'banner')):
            section = 'identity'
        elif record.get('family') == 'routing':
            section = 'routing'
        else:
            section = 'services'
        safe = '[commande sensible masquée]' if _SENSITIVE.search(raw) else raw
        groups[section].append({'line': number, 'text': safe, 'rule': rule})
    return groups
