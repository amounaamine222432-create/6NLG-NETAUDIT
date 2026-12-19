"""Offline NAT reference checks, separate from CIS90 verdicts.

These diagnostics refer only to objects visible in a captured configuration.
They do not prove that an absent object does not exist on a running device.
"""
from __future__ import annotations


def validate_nat_dependencies(ir: dict) -> list[dict]:
    if not isinstance(ir, dict):
        raise TypeError('Expected RouterContractV1 JSON object')
    nat = ir.get('nat') or {}
    rules = nat.get('rules') or []
    pools = nat.get('pools') or []
    interfaces = ir.get('interfaces') or []
    acls = (ir.get('security') or {}).get('acls') or []
    names = {
        'acl': {x['name'] for x in acls if isinstance(x, dict) and x.get('name')},
        'pool': {x['name'] for x in pools if isinstance(x, dict) and x.get('name')},
        'interface': {x['name'] for x in interfaces if isinstance(x, dict) and x.get('name')},
    }
    roles = {x.get('interface_name'): x.get('role')
             for x in (nat.get('interface_roles') or []) if isinstance(x, dict)}
    issues: list[dict] = []

    def add(code: str, target: str, source: str, reference: str):
        issues.append({'code': code, 'target': target,
                       'source_field': source, 'reference': reference,
                       'status': 'REVIEW_REQUIRED'})

    for index, rule in enumerate(rules):
        if not isinstance(rule, dict):
            continue
        target = f'nat.rules[{index}]'
        for field, category in (('acl_reference', 'acl'),
                                ('pool_reference', 'pool'),
                                ('egress_interface', 'interface'),
                                ('ingress_interface', 'interface')):
            reference = rule.get(field)
            if reference and reference not in names[category]:
                add('UNRESOLVED_' + category.upper(), target, field, reference)
        outside = rule.get('egress_interface')
        if outside in names['interface'] and roles.get(outside) != 'outside':
            add('NAT_OUTSIDE_ROLE_NOT_PROVEN', target, 'egress_interface', outside)

    referenced_pools = {rule.get('pool_reference') for rule in rules if isinstance(rule, dict)}
    for index, pool in enumerate(pools):
        if isinstance(pool, dict) and pool.get('name') and pool['name'] not in referenced_pools:
            add('UNUSED_NAT_POOL', f'nat.pools[{index}]', 'name', pool['name'])
    return issues
