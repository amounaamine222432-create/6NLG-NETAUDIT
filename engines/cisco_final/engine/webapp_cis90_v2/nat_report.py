"""Technical NAT findings with source-line evidence, outside CIS90 verdicts."""
from normalizer.domains.nat_validation import validate_nat_dependencies

REMEDIATIONS = {
    'UNRESOLVED_ACL': 'Définir l’ACL référencée, ou corriger son nom dans la règle NAT.',
    'UNRESOLVED_POOL': 'Déclarer le pool NAT référencé, ou corriger son nom.',
    'UNRESOLVED_INTERFACE': 'Déclarer l’interface ou corriger sa référence dans la règle NAT.',
    'NAT_OUTSIDE_ROLE_NOT_PROVEN': 'Vérifier que l’interface WAN possède « ip nat outside ». ',
    'UNUSED_NAT_POOL': 'Vérifier si ce pool doit être utilisé ou supprimé.',
}


def nat_findings(ir, parsing):
    """Map conservative IR diagnostics to recognized, redacted source lines."""
    records = parsing.get('records') or []
    findings = []
    for issue in validate_nat_dependencies(ir):
        ref = issue['reference']
        source_field = issue['source_field']
        matches = []
        for record in records:
            rule = record.get('rule', '')
            values = record.get('values') or {}
            if issue['code'] == 'UNUSED_NAT_POOL':
                if rule == 'services_nat_pool' and values.get('name') == ref:
                    matches.append(record['line'])
            elif rule.startswith('services_nat_') and not rule.startswith('services_nat_no_'):
                key = {'acl_reference': 'acl', 'pool_reference': 'pool',
                       'egress_interface': 'interface', 'ingress_interface': 'interface'}.get(source_field)
                if key and values.get(key) == ref:
                    matches.append(record['line'])
        findings.append({**issue, 'line': matches[-1] if matches else None,
                         'remediation': REMEDIATIONS.get(issue['code'], 'Vérifier la configuration.')})
    return findings
