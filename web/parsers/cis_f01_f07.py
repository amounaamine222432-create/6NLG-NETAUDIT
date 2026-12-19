"""Contextual, conservative IOS 15 state for CIS management families F01–F07.

An extraction layer, not a CIS compliance decision. Credentials are never
retained. Unknown defaults and unsupported command forms are not guessed.
"""
from __future__ import annotations

import re
import hashlib


def parse_f01_f07(content: str) -> dict:
    state = {
        'aaa': {'enabled': None, 'authentication_login': {},
                'authentication_enable': {}, 'accounting': {}, 'authorization': {}},
        'users': {}, 'enable_secret': None, 'password_encryption': None,
        'banners': {}, 'snmp': {'communities': {}, 'hosts': {}, 'traps': None,
                               'groups': {}, 'users': {}},
        'ssh': {'version': None, 'timeout': None, 'retries': None,
                'rsa_modulus': None, 'hostname': None, 'domain': None},
        'services': {}, 'lines': {},
    }
    out = {'schema': '6nlg.cis_f01_f07.v1', 'effective': state,
           'events': [], 'diagnostics': []}
    context = None
    banner_end = None

    def note(num, cmd, family, operation):
        out['events'].append({'line': num, 'family': family,
                              'context': context or 'global', 'operation': operation,
                              'command_family': cmd.split()[0] if cmd.split() else ''})

    def unknown(num, family, reason):
        out['diagnostics'].append({'line': num, 'family': family, 'code': reason})

    def line_state(name):
        return state['lines'].setdefault(name, {
            'login': None, 'access_class': {}, 'exec_timeout': None,
            'transport_input': None, 'transport_output': None,
            'exec_enabled': None, 'password_present': None,
            'privilege': None})

    for number, raw in enumerate(content.splitlines(), 1):
        command = raw.strip()
        if banner_end is not None:
            if banner_end in command:
                banner_end = None
            continue
        if not command or command.startswith('!'):
            if command == '!' and not raw[:1].isspace():
                context = None
            continue
        if command in ('end', 'exit'):
            context = None
            continue
        tokens = command.split()
        neg = tokens[0] in ('no', 'default')
        p = tokens[1:] if neg else tokens
        if not p:
            continue
        if not raw[:1].isspace():
            context = None
            if len(p) >= 3 and p[:2] in (["line", "vty"], ["line", "tty"],
                                         ["line", "con"], ["line", "console"],
                                         ["line", "aux"]):
                group = {'con': 'console'}.get(p[1], p[1])
                if len(p) in (3, 4) and all(x.isdigit() for x in p[2:]):
                    lo = int(p[2]); hi = int(p[-1])
                    if lo <= hi and hi - lo <= 1024:
                        context = [f'{group} {i}' for i in range(lo, hi + 1)]
                        for item in context:
                            line_state(item)
                    else:
                        unknown(number, 'F02', 'INVALID_LINE_RANGE')
                else:
                    unknown(number, 'F02', 'INVALID_LINE_RANGE')
                continue

        if isinstance(context, list):
            for item in context:
                line = line_state(item)
                if p[:2] in (["transport", "input"], ["transport", "output"]):
                    key = 'transport_' + p[1]
                    line[key] = None if neg else p[2:] or None
                    if neg:
                        unknown(number, 'F02', 'DEFAULT_AFTER_NEGATION_UNKNOWN')
                    elif len(p) < 3:
                        unknown(number, 'F02', 'MISSING_TRANSPORT_ARGUMENT')
                    note(number, command, 'F02', 'reset' if neg else 'set')
                elif p[:1] == ['login']:
                    line['login'] = 'disabled' if neg else ' '.join(p[1:]) or 'line_password'
                    note(number, command, 'F01', 'reset' if neg else 'set')
                elif p[:1] == ['password']:
                    line['password_present'] = False if neg else len(p) > 1
                    note(number, 'password', 'F04', 'reset' if neg else 'set')
                elif p[:1] == ['exec']:
                    line['exec_enabled'] = not neg
                    note(number, command, 'F02', 'reset' if neg else 'set')
                elif p[:1] == ['exec-timeout']:
                    if neg or (len(p) in (2, 3) and all(v.isdecimal() for v in p[1:])):
                        line['exec_timeout'] = None if neg else [int(x) for x in p[1:]]
                        note(number, command, 'F02', 'reset' if neg else 'set')
                    else:
                        unknown(number, 'F02', 'INVALID_EXEC_TIMEOUT')
                elif p[:1] == ['access-class'] and len(p) >= 3 and p[2] in ('in', 'out'):
                    if neg:
                        line['access_class'].pop(p[2], None)
                    else:
                        line['access_class'][p[2]] = p[1]
                    note(number, command, 'F02', 'remove' if neg else 'set')
                elif p[:2] == ['privilege', 'level'] and len(p) == 3 and p[2].isdecimal():
                    line['privilege'] = None if neg else int(p[2])
                    note(number, command, 'F02', 'reset' if neg else 'set')
            continue

        if p[:2] == ['aaa', 'new-model'] and len(p) == 2:
            state['aaa']['enabled'] = not neg; note(number, command, 'F01', 'set')
        elif p[:2] == ['aaa', 'authentication'] and len(p) >= 4 and p[2] in ('login', 'enable'):
            bucket = state['aaa']['authentication_' + p[2]]
            if neg: bucket.pop(p[3], None)
            else: bucket[p[3]] = p[4:]
            note(number, 'aaa authentication', 'F01', 'remove' if neg else 'set')
        elif p[:2] in (['aaa', 'accounting'], ['aaa', 'authorization']) and len(p) >= 4:
            bucket = state['aaa'][p[1]]; key = ' '.join(p[2:4])
            if neg: bucket.pop(key, None)
            else: bucket[key] = p[4:]
            note(number, 'aaa ' + p[1], 'F01', 'remove' if neg else 'set')
        elif p[0] == 'username' and len(p) >= 2:
            if neg: state['users'].pop(p[1], None)
            else:
                state['users'][p[1]] = {'privilege': next((int(p[i+1]) for i, v in enumerate(p[:-1])
                    if v == 'privilege' and p[i+1].isdigit()), None),
                    'secret_present': 'secret' in p, 'password_present': 'password' in p}
            note(number, 'username', 'F04', 'remove' if neg else 'set')
        elif p[:2] == ['enable', 'secret']:
            state['enable_secret'] = False if neg else len(p) > 2
            note(number, 'enable secret', 'F04', 'reset' if neg else 'set')
        elif p[:2] == ['service', 'password-encryption'] and len(p) == 2:
            state['password_encryption'] = not neg; note(number, command, 'F04', 'set')
        elif p[0] == 'banner' and len(p) >= 2:
            if neg: state['banners'].pop(p[1], None)
            elif len(p) >= 3:
                state['banners'][p[1]] = True
                delim = p[2][0]
                if command.count(delim) < 2: banner_end = delim
            else: unknown(number, 'F03', 'INVALID_BANNER')
            note(number, 'banner', 'F03', 'remove' if neg else 'set')
        elif p[:2] == ['snmp-server', 'community'] and len(p) >= 3:
            key = hashlib.sha256(p[2].encode('utf-8')).hexdigest()[:16]
            if neg: state['snmp']['communities'].pop(key, None)
            else:
                state['snmp']['communities'][key] = {'mode': next((x for x in p[3:] if x in ('RO','RW')), None),
                                                   'acl': p[-1] if len(p) > 3 and p[-1] not in ('RO','RW') else None}
            note(number, 'snmp-server community', 'F05', 'remove' if neg else 'set')
        elif p[:2] == ['snmp-server', 'host'] and len(p) >= 3:
            if neg: state['snmp']['hosts'].pop(p[2], None)
            else: state['snmp']['hosts'][p[2]] = {'configured': True}
            note(number, 'snmp-server host', 'F05', 'remove' if neg else 'set')
        elif p[:3] == ['snmp-server', 'enable', 'traps']:
            state['snmp']['traps'] = not neg; note(number, 'snmp-server enable traps', 'F05', 'set')
        elif p[:2] in (['snmp-server', 'group'], ['snmp-server', 'user']) and len(p) >= 3:
            key = 'groups' if p[1] == 'group' else 'users'
            identifier = hashlib.sha256(p[2].encode('utf-8')).hexdigest()[:16]
            if neg: state['snmp'][key].pop(identifier, None)
            else: state['snmp'][key][identifier] = {'configured': True, 'privacy': 'priv' in p,
                                             'aes': 'aes' in p}
            note(number, 'snmp-server ' + p[1], 'F05', 'remove' if neg else 'set')
        elif p[0] == 'hostname' and len(p) == 2:
            state['ssh']['hostname'] = None if neg else p[1]; note(number, command, 'F06', 'set')
        elif p[:2] == ['ip', 'domain-name'] and len(p) == 3:
            state['ssh']['domain'] = None if neg else p[2]; note(number, command, 'F06', 'set')
        elif p[:2] == ['ip', 'ssh'] and len(p) == 4 and p[2] in ('version', 'time-out', 'authentication-retries'):
            field = {'time-out': 'timeout', 'authentication-retries': 'retries'}.get(p[2], p[2])
            if p[3].isdigit():
                state['ssh'][field] = None if neg else int(p[3]); note(number, command, 'F06', 'set')
            else: unknown(number, 'F06', 'INVALID_SSH_ARGUMENT')
        elif p[:3] == ['crypto', 'key', 'generate'] and 'modulus' in p:
            i = p.index('modulus')
            if i + 1 < len(p) and p[i+1].isdigit():
                state['ssh']['rsa_modulus'] = int(p[i+1]); note(number, 'crypto key generate', 'F06', 'set')
        elif p[:2] in (['ip', 'bootp'], ['service', 'dhcp'], ['ip', 'identd'],
                        ['service', 'tcp-keepalives-in'], ['service', 'tcp-keepalives-out'],
                        ['service', 'pad'], ['cdp', 'run']):
            key = ' '.join(p)
            state['services'][key] = not neg
            note(number, command, 'F07', 'set')
    return out
