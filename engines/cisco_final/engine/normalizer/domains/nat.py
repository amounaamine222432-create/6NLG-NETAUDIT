"""NAT translations with explicit ACL/interface/pool references.

References are preserved even if their target is missing: existence and
operational validity must be checked independently, never assumed here.
"""
from ipaddress import IPv4Address
from normalizer.common.collections import collection
from schemas.router_contract_v1 import NATRule, NATPool
from normalizer.common.configured import Binding


def handle(state, record):
    rule = record['rule']
    values = record['values']
    if rule == 'services_nat_pool':
        pool = NATPool(name=values['name'], start_address=values['start'],
                       end_address=values['end'], netmask=values['netmask'])
        existing = list(state.c.nat.pools or [])
        sources = {}
        for binding in state.bindings:
            if binding.path.startswith('/nat/pools/'):
                try:
                    index = int(binding.path.split('/')[3])
                except (ValueError, IndexError):
                    continue
                sources[index] = binding.record
        retained = [(old, sources.get(index)) for index, old in enumerate(existing)
                    if old.name != pool.name]
        retained.append((pool, record['source_line']))
        state.unbind('nat/pools')
        state.c.nat.pools = [item for item, _ in retained]
        for index, (_, source) in enumerate(retained):
            if source is None:
                continue
            for field in ('name', 'start_address', 'end_address', 'netmask'):
                state.bindings.append(Binding(f'/nat/pools/{index}/{field}', source))
            state.consumed[source].update(state.records[source]['values'])
            state.mapped.add(source)
        return
    if rule in ('services_nat_static', 'services_nat_static_extendable'):
        candidate = NATRule(
            type='static', source_match=str(IPv4Address(values['inside'])),
            translated_source=str(IPv4Address(values['outside'])),
        )
    elif rule in {
        'services_nat_pat_acl_interface', 'services_nat_dynamic_acl_interface',
        'services_nat_pat_acl_pool', 'services_nat_dynamic_acl_pool',
        'services_nat_no_pat_acl_interface', 'services_nat_no_dynamic_acl_interface',
        'services_nat_no_pat_acl_pool', 'services_nat_no_dynamic_acl_pool',
    }:
        overloaded = 'pat' in rule
        candidate = NATRule(
            type='pat' if overloaded else 'dynamic',
            acl_reference=values['acl'],
            egress_interface=values.get('interface'),
            pool_reference=values.get('pool'),
            overload=overloaded,
        )
    else:
        return

    if rule.startswith('services_nat_no_'):
        existing = state.c.nat.rules
        if existing is None:
            state.consumed[record['source_line']].update(values)
            state.mapped.add(record['source_line'])
            return
        # Explicit removal cancels a prior matching translation without
        # interpreting unspecified device defaults as an empty ruleset.
        matches = [i for i, item in enumerate(existing) if item == candidate]
        for index in reversed(matches):
            state.unbind(f'nat/rules/{index}')
            existing.pop(index)
        # Mark the negative record as handled even if no prior rule existed.
        state.consumed[record['source_line']].update(values)
        state.mapped.add(record['source_line'])
        return

    existing = collection(state.c.nat, 'rules')
    existing.append(candidate)
    state.bind(f'nat/rules/{len(existing) - 1}', record['source_line'])
