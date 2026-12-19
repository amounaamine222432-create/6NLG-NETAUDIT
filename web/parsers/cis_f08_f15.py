"""Cisco IOS 15 CIS F08..F15: contextual extraction and effective-state replay.

This module is deliberately *not* a CIS PASS/FAIL evaluator. Unknown IOS
variants and incomplete configuration remain explicit diagnostics. Never
serialize credential values: only record their presence.
"""
from __future__ import annotations

import ipaddress
import re
from collections import defaultdict

SEVERITY = {name: n for n, name in enumerate((
    'emergencies', 'alerts', 'critical', 'errors', 'warnings',
    'notifications', 'informational', 'debugging'))}
ALIASES = {'GigabitEthernet': 'GigabitEthernet', 'Gi': 'GigabitEthernet',
           'Loopback': 'Loopback', 'Lo': 'Loopback', 'Tunnel': 'Tunnel',
           'Tu': 'Tunnel', 'FastEthernet': 'FastEthernet', 'Fa': 'FastEthernet'}


def _interface(value):
    name = re.sub(r'\s+', '', value)
    m = re.fullmatch(r'([A-Za-z-]+)([\d/.:]+)', name)
    return ALIASES.get(m.group(1), m.group(1)) + m.group(2) if m else name


def _severity(value):
    if value.isdecimal() and 0 <= int(value) <= 7:
        return int(value)
    return SEVERITY.get(value.lower())


def _valid_address(value):
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def parse_terminal_lines_effective(content: str) -> dict:
    """Replay terminal-line stanzas per physical line, including overlaps.

    Unknown command variants do not mutate state. Missing directives remain
    None because the IOS/platform defaults may vary.
    """
    states, events, diagnostics = {}, [], []
    active = []
    for number, raw in enumerate(content.splitlines(), 1):
        cmd = raw.strip()
        if not cmd or cmd.startswith('!'):
            if cmd == '!' and not raw.startswith((' ', '\t')): active = []
            continue
        if cmd in ('exit', 'end'):
            active = []
            continue
        if not raw[0].isspace():
            active = []
            p = cmd.split()
            if len(p) >= 3 and p[0] == 'line' and p[1] in ('vty', 'tty', 'con', 'console', 'aux'):
                family = {'con': 'console', 'console': 'console'}.get(p[1], p[1])
                if len(p) == 4 and p[2].isdecimal() and p[3].isdecimal():
                    lo, hi = int(p[2]), int(p[3])
                elif len(p) == 3 and p[2].isdecimal():
                    lo = hi = int(p[2])
                else:
                    diagnostics.append({'line': number, 'code': 'INVALID_LINE_RANGE'}); continue
                if lo > hi or hi - lo > 1024:
                    diagnostics.append({'line': number, 'code': 'INVALID_LINE_RANGE'}); continue
                active = [f'{family} {i}' for i in range(lo, hi + 1)]
                for item in active:
                    states.setdefault(item, {'transport_input': None, 'transport_output': None,
                                             'login_method': None, 'access_classes': {},
                                             'exec_timeout': None, 'source_lines': []})
            continue
        if not active: continue
        p = cmd.split()
        neg = p[0] == 'no'
        x = p[1:] if neg else p
        if x[:2] == ['transport', 'input'] or x[:2] == ['transport', 'output']:
            prop = 'transport_' + x[1]
            if neg and len(x) > 2:
                # Cisco documents a "no transport input ..." form; it resets
                # configuration toward platform defaults, not necessarily
                # to an empty protocol set. Never retain the prior Telnet value
                # as if the negation were absent.
                diagnostics.append({'line': number, 'code': 'DEFAULT_AFTER_NEGATION_UNKNOWN',
                                    'command': cmd})
            val = None if neg else x[2:]
            if not neg and not val:
                diagnostics.append({'line': number, 'code': 'MISSING_TRANSPORT_ARGUMENT'}); continue
        elif x[:1] == ['login']:
            prop = 'login_method'
            val = 'disabled' if neg else (' '.join(x[1:]) or 'line_password')
        elif x[:1] == ['exec-timeout']:
            prop = 'exec_timeout'
            val = None if neg else x[1:]
            if not neg and (not val or not all(t.isdecimal() for t in val)):
                diagnostics.append({'line': number, 'code': 'INVALID_EXEC_TIMEOUT'}); continue
        elif x[:1] == ['access-class'] and len(x) >= 3 and x[2] in ('in', 'out'):
            prop = 'access_classes'
            val = (x[1], x[2])
        else:
            continue
        for item in active:
            obj = states[item]
            if prop == 'access_classes':
                if neg: obj[prop].pop(val[1], None)
                else: obj[prop][val[1]] = val[0]
            else:
                obj[prop] = val
            obj['source_lines'].append(number)
            events.append({'line': number, 'line_id': item, 'command': cmd,
                           'operation': 'reset' if neg else 'set', 'field': prop})
    return {'lines': states, 'events': events, 'diagnostics': diagnostics}


def parse_f08_f15(content: str, *, source_complete: bool = True) -> dict:
    """Analyze CIS F08-F15 from raw IOS configuration, independently of other families.

    ``source_complete=False`` prevents missing references being classified as
    definitive failures. The caller's old parsed structures are not changed.
    """
    data = {
        'schema': '6nlg.cis_f08_f15.v1', 'source_complete': source_complete,
        'events': [], 'diagnostics': [], 'terminal': parse_terminal_lines_effective(content), 'effective': {
            'logging': {'enabled': None, 'buffer': None, 'console': None,
                        'hosts': {}, 'trap': None, 'timestamps_debug': None,
                        'timestamps_log': None, 'source_interface': None},
            'ntp': {'authenticate': None, 'keys': {}, 'trusted_keys': [],
                    'servers': {}, 'peers': {}, 'source_interface': None},
            'interfaces': {}, 'aaa_sources': {}, 'tftp_source_interface': None,
            'ip_source_route': None, 'acls': {}, 'key_chains': {},
            'eigrp': {'classic': {}, 'named': {}}, 'ospf': {},
            'rip': {'enabled': False, 'version': None, 'networks': []},
        },
    }
    state = data['effective']
    ctx = ('global', None, None)
    banner_end = None

    def record(line, raw, family, action='set', status='VALID', detail=None):
        data['events'].append({'line': line, 'raw': raw, 'family': family,
                               'context': list(ctx), 'action': action,
                               'syntax_status': status})
        if status != 'VALID':
            data['diagnostics'].append({'line': line, 'code': status,
                                        'command': raw, 'detail': detail})

    def issue(line, code, detail):
        data['diagnostics'].append({'line': line, 'code': code, 'detail': detail})

    def interface_state(name):
        return state['interfaces'].setdefault(name, {
            'exists': True, 'addresses': [], 'proxy_arp': None,
            'urpf': None, 'shutdown': None, 'acl_in': None, 'acl_out': None,
            'eigrp_auth': {}, 'ospf': {'keys': {}, 'auth_override': None,
                                      'process': None, 'area': None},
            'rip_auth': {'chain': None, 'mode': None}})

    def keychain(name):
        return state['key_chains'].setdefault(name, {'keys': {}})

    def parse_global(cmd, line):
        t = cmd.split()
        neg = t[0] == 'no'
        p = t[1:] if neg else t
        if not p:
            return False
        log = state['logging']
        ntp = state['ntp']
        if p == ['logging', 'on']:
            log['enabled'] = not neg
            record(line, cmd, 'F08', 'clear' if neg else 'set')
        elif p[:2] == ['logging', 'buffered']:
            if neg and len(p) == 2:
                log['buffer'] = {'enabled': False}
            elif not neg and len(p) <= 4:
                args = p[2:]
                sizes = [int(x) for x in args if x.isdecimal() and int(x) > 7]
                levels = [_severity(x) for x in args if not (x.isdecimal() and int(x) > 7)]
                if len(sizes) > 1 or len(levels) > 1 or (levels and levels[0] is None):
                    record(line, cmd, 'F08', status='INVALID'); return True
                log['buffer'] = {'enabled': True, 'size_bytes': sizes[0] if sizes else None,
                                 'severity': levels[0] if levels else None}
            else:
                record(line, cmd, 'F08', status='UNSUPPORTED'); return True
            record(line, cmd, 'F08', 'clear' if neg else 'set')
        elif p[:2] in (['logging', 'console'], ['logging', 'trap']):
            key = p[1]
            if neg and len(p) == 2:
                log[key] = {'enabled': False} if key == 'console' else None
            elif not neg and len(p) in (2, 3):
                level = _severity(p[2]) if len(p) == 3 else None
                if len(p) == 3 and level is None:
                    record(line, cmd, 'F08', status='INVALID'); return True
                log[key] = {'enabled': True, 'severity': level} if key == 'console' else level
            else:
                record(line, cmd, 'F08', status='UNSUPPORTED'); return True
            record(line, cmd, 'F08', 'clear' if neg else 'set')
        elif p[:2] == ['logging', 'source-interface']:
            if neg and len(p) == 2:
                log['source_interface'] = None
            elif not neg and len(p) >= 3:
                log['source_interface'] = _interface(' '.join(p[2:]))
            else:
                record(line, cmd, 'F08', status='INVALID'); return True
            record(line, cmd, 'F08', 'clear' if neg else 'set')
        elif p[0] == 'logging' and ((len(p) >= 3 and p[1] == 'host') or
                                    (len(p) == 2 and _valid_address(p[1]))):
            idx = 2 if p[1] == 'host' else 1
            rest = p[idx:]
            if rest[:1] == ['vrf'] and len(rest) > 2:
                vrf, rest = rest[1], rest[2:]
            else:
                vrf = None
            if not rest or not _valid_address(rest[0]):
                record(line, cmd, 'F08', status='INVALID'); return True
            key = (vrf or 'default') + '|' + rest[0]
            if neg:
                log['hosts'].pop(key, None)
            else:
                log['hosts'][key] = {'address': rest[0], 'vrf': vrf,
                                     'options': rest[1:], 'source_line': line}
            record(line, cmd, 'F08', 'remove' if neg else 'add')
        elif p[:3] == ['service', 'timestamps', 'debug'] or p[:3] == ['service', 'timestamps', 'log']:
            if len(p) >= 3:
                key = 'timestamps_' + p[2]
                if neg and len(p) == 3:
                    log[key] = None
                elif not neg and len(p) >= 4 and p[3] in ('datetime', 'uptime'):
                    log[key] = {'mode': p[3], 'options': p[4:]}
                else:
                    record(line, cmd, 'F08', status='UNSUPPORTED'); return True
                record(line, cmd, 'F08', 'clear' if neg else 'set')
        elif p == ['ntp', 'authenticate']:
            ntp['authenticate'] = not neg
            record(line, cmd, 'F09', 'clear' if neg else 'set')
        elif p[:2] == ['ntp', 'authentication-key']:
            if len(p) < 3 or not p[2].isdecimal():
                record(line, cmd, 'F09', status='INVALID'); return True
            if neg:
                ntp['keys'].pop(p[2], None)
            elif len(p) >= 5 and p[3] in ('md5',):
                ntp['keys'][p[2]] = {'algorithm': p[3], 'secret_present': True,
                                     'source_line': line}
            else:
                record(line, cmd, 'F09', status='UNSUPPORTED'); return True
            redacted = cmd if neg else 'ntp authentication-key ' + p[2] + ' ' + p[3] + ' [SECRET_MASKED]'
            record(line, redacted, 'F09', 'remove' if neg else 'set')
        elif p[:2] == ['ntp', 'trusted-key']:
            if len(p) < 3 or not all(x.isdecimal() for x in p[2:]):
                record(line, cmd, 'F09', status='UNSUPPORTED'); return True
            keys = set(ntp['trusted_keys'])
            for k in p[2:]:
                (keys.discard if neg else keys.add)(k)
            ntp['trusted_keys'] = sorted(keys, key=int)
            record(line, cmd, 'F09', 'remove' if neg else 'add')
        elif p[:2] in (['ntp', 'server'], ['ntp', 'peer']):
            rest = p[2:]
            vrf = None
            if rest[:1] == ['vrf'] and len(rest) >= 3:
                vrf, rest = rest[1], rest[2:]
            if not rest:
                record(line, cmd, 'F09', status='INVALID'); return True
            target = rest[0]
            collection = ntp['servers' if p[1] == 'server' else 'peers']
            identity = (vrf or 'default') + '|' + target
            if neg:
                collection.pop(identity, None)
            else:
                options = rest[1:]
                kid = options[options.index('key') + 1] if 'key' in options and options.index('key') + 1 < len(options) else None
                collection[identity] = {'target': target, 'vrf': vrf,
                                        'key_id': kid, 'options': options, 'line': line}
            record(line, cmd, 'F09', 'remove' if neg else 'add')
        elif p[:2] == ['ntp', 'source']:
            ntp['source_interface'] = None if neg else _interface(' '.join(p[2:])) if len(p) >= 3 else None
            record(line, cmd, 'F10', 'clear' if neg else 'set')
        elif p[:3] == ['ip', 'tftp', 'source-interface']:
            state['tftp_source_interface'] = None if neg else _interface(' '.join(p[3:])) if len(p) >= 4 else None
            record(line, cmd, 'F10', 'clear' if neg else 'set')
        elif p[:3] in (['ip', 'radius', 'source-interface'], ['ip', 'tacacs', 'source-interface']):
            state['aaa_sources'][p[1]] = None if neg else _interface(' '.join(p[3:])) if len(p) >= 4 else None
            record(line, cmd, 'F10', 'clear' if neg else 'set')
        elif p == ['ip', 'source-route']:
            state['ip_source_route'] = not neg
            record(line, cmd, 'F11', 'clear' if neg else 'set')
        elif p[:3] == ['ip', 'access-list', 'extended'] and len(p) == 4:
            if neg:
                state['acls'].pop(p[3], None)
            else:
                state['acls'].setdefault(p[3], [])
            record(line, cmd, 'F12', 'remove' if neg else 'open')
        elif p[:2] == ['key', 'chain'] and len(p) == 3:
            if neg:
                state['key_chains'].pop(p[2], None)
            else:
                keychain(p[2])
            record(line, cmd, 'F13/F15', 'remove' if neg else 'open')
        elif p[:2] == ['interface', 'Loopback'] or (p[0] == 'interface' and len(p) >= 2):
            name = _interface(' '.join(p[1:]))
            if neg:
                state['interfaces'].pop(name, None)
            else:
                interface_state(name)
            record(line, cmd, 'F10/F11', 'remove' if neg else 'open')
        else:
            return False
        return True

    def parse_sub(cmd, line):
        t = cmd.split()
        neg = bool(t) and t[0] == 'no'
        p = t[1:] if neg else t
        kind, name, extra = ctx
        if not p:
            return False
        if kind == 'interface':
            obj = interface_state(name)
            if p[:2] == ['ip', 'address']:
                if neg:
                    obj['addresses'] = []
                elif len(p) >= 4:
                    obj['addresses'].append({'address': p[2], 'mask': p[3]})
                else:
                    record(line, cmd, 'F10', status='INVALID'); return True
                record(line, cmd, 'F10', 'clear' if neg else 'add'); return True
            if p == ['ip', 'proxy-arp']:
                obj['proxy_arp'] = not neg
                record(line, cmd, 'F11'); return True
            if p[:5] == ['ip', 'verify', 'unicast', 'source', 'reachable-via']:
                obj['urpf'] = None if neg else {'mode': p[5] if len(p) > 5 else None, 'options': p[6:]}
                record(line, cmd, 'F11'); return True
            if p == ['shutdown']:
                obj['shutdown'] = not neg
                record(line, cmd, 'F11'); return True
            if p[:2] == ['ip', 'access-group'] and len(p) == 4 and p[3] in ('in', 'out'):
                obj['acl_' + p[3]] = None if neg else p[2]
                record(line, cmd, 'F12'); return True
            if p[:3] == ['ip', 'authentication', 'key-chain'] and len(p) >= 6 and p[3] == 'eigrp':
                obj['eigrp_auth'].setdefault(p[4], {})['chain'] = None if neg else p[5]
                record(line, cmd, 'F13'); return True
            if p[:3] == ['ip', 'authentication', 'mode'] and len(p) >= 5 and p[3] == 'eigrp':
                obj['eigrp_auth'].setdefault(p[4], {})['mode'] = None if neg else p[5] if len(p) > 5 else None
                record(line, cmd, 'F13'); return True
            if p[:3] == ['ip', 'ospf', 'message-digest-key'] and len(p) >= 4:
                if neg:
                    obj['ospf']['keys'].pop(p[3], None)
                elif len(p) >= 6 and p[4] == 'md5':
                    obj['ospf']['keys'][p[3]] = {'algorithm': 'md5', 'secret_present': True}
                else:
                    record(line, cmd, 'F14', status='INVALID'); return True
                masked = cmd if neg else 'ip ospf message-digest-key ' + p[3] + ' md5 [SECRET_MASKED]'
                record(line, masked, 'F14'); return True
            if p[:3] == ['ip', 'ospf', 'authentication']:
                obj['ospf']['auth_override'] = None if neg else ' '.join(p[3:])
                record(line, cmd, 'F14'); return True
            if p[:2] == ['ip', 'ospf'] and len(p) >= 5 and p[3] == 'area':
                obj['ospf']['process'], obj['ospf']['area'] = p[2], p[4]
                record(line, cmd, 'F14'); return True
            if p[:4] == ['ip', 'rip', 'authentication', 'key-chain']:
                obj['rip_auth']['chain'] = None if neg else p[4] if len(p) > 4 else None
                record(line, cmd, 'F15'); return True
            if p[:4] == ['ip', 'rip', 'authentication', 'mode']:
                obj['rip_auth']['mode'] = None if neg else p[4] if len(p) > 4 else None
                record(line, cmd, 'F15'); return True
        if kind == 'acl':
            rows = state['acls'].setdefault(name, [])
            if neg and len(p) == 1 and p[0].isdecimal():
                rows[:] = [r for r in rows if r['sequence'] != int(p[0])]
                record(line, cmd, 'F12', 'remove'); return True
            seq = int(p[0]) if p[0].isdecimal() else None
            part = p[1:] if seq is not None else p
            if part and part[0] in ('deny', 'permit', 'remark'):
                if seq is not None:
                    rows[:] = [r for r in rows if r['sequence'] != seq]
                rows.append({'sequence': seq, 'action': part[0], 'tokens': part[1:], 'line': line})
                record(line, cmd, 'F12', 'add'); return True
        if kind in ('chain', 'key'):
            if p[:1] == ['key'] and len(p) == 2:
                if neg:
                    keychain(name)['keys'].pop(p[1], None)
                else:
                    keychain(name)['keys'].setdefault(p[1], {'secret_present': False})
                record(line, cmd, 'F13/F15', 'remove' if neg else 'open'); return True
        if kind == 'key' and p[:1] == ['key-string']:
            k = keychain(name)['keys'].setdefault(extra, {})
            k['secret_present'] = not neg
            record(line, '[secret masked]' if not neg else cmd, 'F13/F15'); return True
        if kind == 'ospf' and p[:1] == ['area'] and len(p) >= 3:
            if p[2] == 'authentication':
                state['ospf'].setdefault(name, {'areas': {}, 'networks': []})['areas'][p[1]] = None if neg else ' '.join(p[3:]) or 'plain'
                record(line, cmd, 'F14'); return True
            if p[2] == 'authentication' or p[2] == 'network':
                record(line, cmd, 'F14'); return True
        if kind == 'rip':
            if p[0] == 'version' and len(p) == 2:
                state['rip']['version'] = None if neg else p[1]
                record(line, cmd, 'F15'); return True
            if p[0] == 'network' and len(p) == 2:
                networks = state['rip']['networks']
                if neg:
                    if p[1] in networks: networks.remove(p[1])
                elif p[1] not in networks:
                    networks.append(p[1])
                record(line, cmd, 'F15'); return True
        if kind == 'eigrp_af':
            if p[:1] == ['af-interface'] and len(p) >= 2:
                target = _interface(' '.join(p[1:])) if p[1] != 'default' else 'default'
                af = state['eigrp']['named'].setdefault(name, {})
                af.setdefault('interfaces', {}).setdefault(target, {})
                record(line, cmd, 'F13', 'open'); return True
        if kind == 'eigrp_af_interface':
            obj = state['eigrp']['named'].setdefault(name, {}).setdefault('interfaces', {}).setdefault(extra, {})
            if p[:2] == ['authentication', 'key-chain']:
                obj['chain'] = None if neg else p[2] if len(p) > 2 else None
                record(line, cmd, 'F13'); return True
            if p[:2] == ['authentication', 'mode']:
                obj['mode'] = None if neg else p[2] if len(p) > 2 else None
                record(line, cmd, 'F13'); return True
        return False

    for line, original in enumerate(content.splitlines(), 1):
        cmd = original.strip()
        if not cmd:
            continue
        if banner_end:
            if banner_end in cmd: banner_end = None
            continue
        if cmd.startswith('banner ') and len(cmd.split()) >= 3:
            banner_end = cmd.split()[2]
            if cmd.count(banner_end) >= 2: banner_end = None
            continue
        if cmd == '!':
            if not original[0].isspace(): ctx = ('global', None, None)
            continue
        if cmd in ('end', 'configure terminal', 'conf t'):
            ctx = ('global', None, None)
            continue
        if cmd == 'exit':
            ctx = ('global', None, None)
            continue
        if cmd == 'exit-af-interface' and ctx[0] == 'eigrp_af_interface':
            ctx = ('eigrp_af', ctx[1], None)
            continue
        if cmd == 'exit-address-family':
            ctx = ('global', None, None)
            continue
        if not original[0].isspace():
            ctx = ('global', None, None)
            t = cmd.split()
            if len(t) >= 2 and t[0] == 'interface' and t[1][0].isalpha():
                name = _interface(' '.join(t[1:]))
                interface_state(name)
                ctx = ('interface', name, None)
                record(line, cmd, 'F10/F11', 'open'); continue
            if len(t) == 3 and t[:2] == ['key', 'chain']:
                keychain(t[2]); ctx = ('chain', t[2], None)
                record(line, cmd, 'F13/F15', 'open'); continue
            if len(t) == 4 and t[:3] == ['ip', 'access-list', 'extended']:
                state['acls'].setdefault(t[3], []); ctx = ('acl', t[3], None)
                record(line, cmd, 'F12', 'open'); continue
            if len(t) >= 3 and t[:2] == ['router', 'ospf']:
                state['ospf'].setdefault(t[2], {'areas': {}, 'networks': []})
                ctx = ('ospf', t[2], None); record(line, cmd, 'F14', 'open'); continue
            if t == ['router', 'rip']:
                state['rip']['enabled'] = True
                ctx = ('rip', 'rip', None); record(line, cmd, 'F15', 'open'); continue
            if len(t) == 3 and t[:2] == ['router', 'eigrp']:
                state['eigrp']['named'].setdefault(t[2], {})
                ctx = ('eigrp', t[2], None); record(line, cmd, 'F13', 'open'); continue
            if parse_global(cmd, line): continue
        else:
            if ctx[0] in ('chain', 'key') and re.fullmatch(r'key\s+\d+', cmd):
                kid = cmd.split()[1]
                keychain(ctx[1])['keys'].setdefault(kid, {'secret_present': False})
                record(line, cmd, 'F13/F15', 'open')
                ctx = ('key', ctx[1], kid)
                continue
            if ctx[0] == 'eigrp' and cmd.startswith('address-family '):
                state['eigrp']['named'].setdefault(ctx[1], {})['address_family'] = cmd[len('address-family '):]
                record(line, cmd, 'F13', 'open')
                ctx = ('eigrp_af', ctx[1], None)
                continue
            if ctx[0] == 'eigrp_af' and cmd.startswith('af-interface '):
                target = cmd[len('af-interface '):]
                target = target if target == 'default' else _interface(target)
                state['eigrp']['named'].setdefault(ctx[1], {}).setdefault('interfaces', {}).setdefault(target, {})
                record(line, cmd, 'F13', 'open')
                ctx = ('eigrp_af_interface', ctx[1], target)
                continue
            if parse_sub(cmd, line): continue
        # An unknown command is retained by the original parser. This module
        # reports only relevant candidates, not the entire Cisco grammar.
        if cmd.startswith(('logging ', 'no logging ', 'ntp ', 'no ntp ',
                           'ip authentication ', 'no ip authentication ',
                           'ip rip authentication ', 'ip ospf ',
                           'authentication ', 'no authentication ')):
            record(line, cmd, 'F08-F15', status='UNSUPPORTED', detail='command or context')

    # Cross-object checks are diagnostics, never implicit CIS compliance.
    for target in state['ntp']['servers'].values():
        kid = target['key_id']
        if kid and kid not in state['ntp']['keys']:
            issue(target['line'], 'NTP_KEY_UNRESOLVED', kid)
        if kid and kid not in state['ntp']['trusted_keys']:
            issue(target['line'], 'NTP_KEY_UNTRUSTED', kid)
    for label, name in [('logging', state['logging']['source_interface']),
                        ('ntp', state['ntp']['source_interface']),
                        ('tftp', state['tftp_source_interface'])]:
        if name and name not in state['interfaces']:
            issue(None, 'UNRESOLVED_SOURCE_INTERFACE' if source_complete else 'SOURCE_INTERFACE_NOT_IN_EXTRACT', f'{label}:{name}')
    for interface, obj in state['interfaces'].items():
        for protocol, key in [('rip', obj['rip_auth']['chain'])]:
            if key and key not in state['key_chains']:
                issue(None, 'UNRESOLVED_KEY_CHAIN', f'{interface}:{protocol}:{key}')
        for asn, auth in obj['eigrp_auth'].items():
            if auth.get('chain') and auth['chain'] not in state['key_chains']:
                issue(None, 'UNRESOLVED_KEY_CHAIN', f'{interface}:eigrp:{asn}:{auth["chain"]}')
        if obj['acl_in'] and obj['acl_in'] not in state['acls']:
            issue(None, 'UNRESOLVED_ACL', f'{interface}:{obj["acl_in"]}')
    return data
