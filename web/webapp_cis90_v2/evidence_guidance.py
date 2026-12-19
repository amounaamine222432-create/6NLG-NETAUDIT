"""Conservative CLI evidence suggestions for Cisco IOS 15.

These are operator-run READ-ONLY suggestions, not assertions that a CIS rule
is solved by the output. A CFG candidate and an operational observation must
be qualified separately by their consuming engine.
"""
from __future__ import annotations

# A small reviewed mapping. Default is deliberately generic and does not
# invent a rule-specific 'show' command for all 87 CIS controls.
COMMANDS = {
    '1.1.1': ('show running-config | include ^aaa new-model',),
    '1.2.9': ('show running-config | section ^line vty',),
    '1.2.10': ('show running-config | section ^line vty',),
    '1.5.1': ('show running-config | include ^snmp-server',),
    '1.5.6': ('show snmp user', 'show running-config | include ^snmp-server'),
    '1.5.7': ('show snmp group', 'show running-config | include ^snmp-server'),
    '1.5.8': ('show running-config | include ^snmp-server',),
    '1.5.9': ('show snmp user', 'show running-config | include ^snmp-server'),
    '1.5.10': ('show snmp user', 'show snmp group'),
    '2.1.1.1.3': ('show ip ssh',),
    '2.1.1.1.4': ('show running-config | include ^ip ssh',),
    '2.1.1.1.5': ('show running-config | include ^ip ssh',),
    '2.1.1.2': ('show ip ssh', 'show running-config | include ^ip ssh'),
    '2.2.1': ('show running-config | include ^logging', 'show logging'),
    '2.3.1.1': ('show running-config | include ^ntp', 'show ntp associations'),
}

def enrich(requests):
    for entry in requests.get('controls', []):
        cid = str(entry.get('cis_id', ''))
        cmds = COMMANDS.get(cid)
        entry['commands'] = list(cmds or ('show running-config',))
        entry['command_scope'] = ('Commande(s) suggérée(s) pour collecte, à valider sur la version et le modèle du routeur. '
                                  'La sortie ne prouve pas automatiquement la conformité; une collecte filtrée '
                                  'ne démontre pas une absence exhaustive.')
        entry['missing_evidence_type'] = 'CLI/CFG ou contexte opérationnel selon le contrôle'
    return requests
