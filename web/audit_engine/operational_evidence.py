"""Strict optional evidence adapter for CIS90, without silent compliance defaults.

All keys are optional. Omitted information remains unknown. In particular a
declared configuration scope is not proof that a device has no AUX/TTY lines.
"""
import re


def normalize_evidence(raw):
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise ValueError('Les preuves opérationnelles doivent être un objet JSON.')
    allowed = {'snmp_in_use', 'tftp_in_use', 'show_ip_ssh', 'rsa_modulus_bits',
               'show_crypto_key_mypubkey_rsa', 'urpf_interfaces', 'line_inventory'}
    if set(raw) - allowed:
        raise ValueError('Champ de preuve opérationnelle inconnu.')
    result = dict(raw)
    for key in ('snmp_in_use', 'tftp_in_use'):
        if key in raw and type(raw[key]) is not bool:
            raise ValueError('Déclaration métier invalide : ' + key)
    if 'show_ip_ssh' in raw and (not isinstance(raw['show_ip_ssh'], str)
                                   or len(raw['show_ip_ssh']) > 8000):
        raise ValueError('Sortie show ip ssh invalide.')
    size = raw.get('rsa_modulus_bits')
    if size is not None and (type(size) is not int or not 512 <= size <= 16384):
        raise ValueError('Taille RSA déclarée invalide.')
    show = raw.get('show_crypto_key_mypubkey_rsa')
    if show is not None:
        if not isinstance(show, str) or len(show) > 65536:
            raise ValueError('Sortie RSA invalide.')
        # A hex key dump cannot be converted into a trusted bit length by
        # counting printed characters: require an explicit size indication.
        matches = {int(m) for m in re.findall(
            r'(?im)\b(?:modulus\s*(?:size|length)?|key\s*(?:size|length))\s*[:=]\s*(\d{3,5})\s*(?:bits?)?\b',
            show)}
        if len(matches) > 1:
            raise ValueError('Tailles RSA contradictoires dans la sortie Cisco.')
        if matches:
            observed = next(iter(matches))
            if not 512 <= observed <= 16384:
                raise ValueError('Taille RSA observée invalide.')
            if size is not None and size != observed:
                raise ValueError('Taille RSA déclarée différente de la sortie Cisco.')
            result['rsa_modulus_bits'] = observed
            result['rsa_evidence_source'] = 'show_crypto_key_mypubkey_rsa'
    if 'urpf_interfaces' in raw:
        scope = raw['urpf_interfaces']
        if (not isinstance(scope, list) or not scope or len(scope) > 256
                or any(not isinstance(x, str) or not 1 <= len(x) <= 128 for x in scope)
                or len(set(scope)) != len(scope)):
            raise ValueError('Périmètre uRPF invalide : liste non vide de noms uniques attendue.')
    if 'line_inventory' in raw:
        inventory = raw['line_inventory']
        if (not isinstance(inventory, dict)
                or set(inventory) != {'source', 'aux_present', 'tty_present'}
                or inventory['source'] != 'operator_verified_show_line'
                or type(inventory['aux_present']) is not bool
                or type(inventory['tty_present']) is not bool):
            raise ValueError('Inventaire AUX/TTY invalide : preuve show line vérifiée requise.')
    return result
