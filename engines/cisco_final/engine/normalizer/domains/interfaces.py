"""Router L3 interfaces, addressing, bindings and routed encapsulation."""
from .routing import authentication
from ipaddress import IPv4Address, ip_interface
from normalizer.common.collections import collection
from schemas import router_contract_v1 as s
from normalizer.common.validation import boolean
from normalizer.common.addresses import prefix_length, area_id
from normalizer.common.configured import Binding


def _nat_role(state, interface, values, line):
    """Keep one effective NAT role per interface with source provenance.

    Later commands for the same interface replace the earlier role; bindings
    are reindexed so removed entries never point to stale source lines.
    """
    role = values['role']
    if role not in ('inside', 'outside'):
        return
    previous = list(state.c.nat.interface_roles or [])
    sources = {}
    for binding in state.bindings:
        if binding.path.startswith('/nat/interface_roles/'):
            try:
                index = int(binding.path.split('/')[3])
            except (IndexError, ValueError):
                continue
            sources[index] = binding.record
    retained = [(old, sources.get(i)) for i, old in enumerate(previous)
                if old.interface_name != interface.name]
    retained.append((s.NATInterfaceRole(interface_name=interface.name, role=role), line))
    state.unbind('nat/interface_roles')
    state.c.nat.interface_roles = [entry for entry, _ in retained]
    for index, (_, source) in enumerate(retained):
        if source is None:
            continue
        for field in ('interface_name', 'role'):
            state.bindings.append(Binding(f'/nat/interface_roles/{index}/{field}', source))
        state.consumed[source].update(state.records[source]['values'])
        state.mapped.add(source)


def _acl_attachment(state, item, path, rule, values, line):
    """Keep the effective ACL per address family and direction, with provenance."""
    direction = {'in': 'ingress', 'out': 'egress'}.get(values.get('direction'))
    if direction is None:
        return
    family = 'ipv6' if rule.startswith('if_acl6') else 'ipv4'
    remove = rule.endswith('_remove')
    key = (item.name, direction, family)
    # Reconstruct the family of older attachments from their source TTP rule.
    previous = list(state.c.security.acl_attachments or [])
    sources = {}
    for binding in state.bindings:
        if binding.path.startswith('/security/acl_attachments/'):
            try:
                index = int(binding.path.split('/')[3])
            except (IndexError, ValueError):
                continue
            sources[index] = binding.record
    retained = []
    for index, attachment in enumerate(previous):
        source = sources.get(index)
        source_rule = state.records.get(source, {}).get('rule', '')
        old_family = 'ipv6' if source_rule.startswith('if_acl6') else 'ipv4'
        if (attachment.interface_name, attachment.direction, old_family) == key:
            # A negation of a different ACL does not remove the effective ACL.
            if remove and attachment.acl_name != values['acl']:
                retained.append((attachment, source))
            continue
        retained.append((attachment, source))
    if not remove:
        retained.append((s.ACLAttachment(acl_name=values['acl'],
                                        interface_name=item.name, direction=direction), line))
    # Re-index all attachment bindings together; otherwise deletion leaves stale indices.
    state.unbind('security/acl_attachments')
    state.c.security.acl_attachments = [entry for entry, _ in retained] or None
    for index, (_, source) in enumerate(retained):
        if source is None:
            continue
        for attr in ('acl_name', 'interface_name', 'direction'):
            state.bindings.append(Binding(f'/security/acl_attachments/{index}/{attr}', source))
        state.consumed[source].update(state.records[source]['values'])
        state.mapped.add(source)
    # Project the current ingress/egress inventory from effective attachments.
    for bound_direction, field in (('ingress', 'acl_ingress'), ('egress', 'acl_egress')):
        associated = [(a.acl_name, source) for a, source in retained
                      if a.interface_name == item.name and a.direction == bound_direction]
        state.unbind(path + '/' + field)
        setattr(item, field, [name for name, _ in associated] or None)
        for index, (_, source) in enumerate(associated):
            if source is not None:
                state.bindings.append(Binding(f'/{path}/{field}/{index}', source))
                state.consumed[source].update(state.records[source]['values'])
                state.mapped.add(source)
    # The removal itself has no positive ACL leaf to bind; record its recognized fields.
    if remove:
        state.consumed[line].update(values)
        state.mapped.add(line)


def handle(state,r):
    if r['rule'].startswith('auth_if_'):
        state.defer(r)
        return
    if r['rule']=='if_service_instance' or any(state.records.get(n,{}).get('rule')=='if_service_instance' for n in r['context_lines']):
        return
    if r['rule'] in ('catalogue_dhcp4','catalogue_sap') or r['rule']=='if_pim' and r['values'].get('mode')=='bsr-border':
        return assignment_method(state,r)
    if len(r['context_lines']) != 1:
        return
    entry = state.entity(r['source_line'])
    if not entry:
        return
    item, path = entry
    rule, v, line = (r['rule'], r['values'], r['source_line'])
    fields = {'if_description': ('description', 'value'), 'if_mtu': ('mtu', 'mtu'), 'if_vrf': ('vrf', 'vrf'), 'if_legacy_vrf': ('vrf', 'vrf')}
    if rule in fields:
        field, key = fields[rule]
        state.assign(item, field, v[key], path, line)
    elif rule in ('if_shutdown', 'if_no_shutdown'):
        state.assign(item, 'admin_enabled', boolean(v['enabled']), path, line)
    elif rule == 'if_nat_role':
        _nat_role(state, item, v, line)
    elif rule in ('if_ipv4', 'if_ipv4_secondary'):
        state.unbind(path + '/ipv4/addresses',descendants=False)
        length = prefix_length(v['mask'])
        address = str(IPv4Address(v['address']))
        cidr = f'{address}/{length}'
        official = state.official_interfaces.get(item.name, {})
        match = next((s for s in official.get('ipv4_addresses', []) if s.get('ip') == cidr), None)
        if match:
            parsed = ip_interface(match['ip'])
            address, length = (str(parsed.ip), parsed.network.prefixlen)
        collection(item.ipv4, 'addresses').append(s.IPv4InterfaceAddress(address=address, prefix_length=length, secondary=rule == 'if_ipv4_secondary'))
        state.bind(path + f'/ipv4/addresses/{len((item.ipv4.addresses or [])) - 1}', line)
    elif rule == 'if_ipv6':
        collection(item.ipv6, 'addresses').append(s.IPv6InterfaceAddress(address=v['address'], prefix_length=v['prefix_length']))
        state.bind(path + f'/ipv6/addresses/{len((item.ipv6.addresses or [])) - 1}', line)
    elif rule in ('if_acl4', 'if_acl6', 'if_acl4_remove', 'if_acl6_remove'):
        _acl_attachment(state, item, path, rule, v, line)
    elif rule == 'if_lag':
        name = 'Port-channel' + str(v['lag_id'])
        lag = next((x for x in (state.c.interface_aggregations or []) if x.name == name), None)
        if lag is None:
            lag = s.LAG(name=name, lacp_mode=v['mode'])
            collection(state.c, 'interface_aggregations').append(lag)
        if lag.lacp_mode != v['mode']:
            return
        collection(lag, 'members').append(item.name)
        state.assign(item, 'lag', name, path, line)
        state.bind(f'interface_aggregations/{(state.c.interface_aggregations or []).index(lag)}', line)
    elif rule == 'if_ospf2':
        process = next((p for p in (state.c.routing.ospf or []) if p.identifier == v['process'] and p.version == 2 and p.network_instance == item.vrf), None)
        if process is None:
            process = s.OSPFProcess(identifier=v['process'], network_instance=item.vrf, version=2)
            collection(state.c.routing, 'ospf').append(process)
            state.bind(f'routing/ospf/{len((state.c.routing.ospf or [])) - 1}/identifier', line)
            state.bind(f'routing/ospf/{len((state.c.routing.ospf or [])) - 1}/version', line)
        if process.network_instance is not None:
            state.bind(f'routing/ospf/{(state.c.routing.ospf or []).index(process)}/network_instance', line)
        area = area_id(v['area'])
        group = next((s for s in (process.areas or []) if s.area_id == area), None)
        if group is None:
            group = s.OSPFArea(area_id=area)
            collection(process, 'areas').append(group)
        collection(group, 'interfaces').append(item.name)
        collection(item, 'ospf_bindings').append(s.OSPFBinding(version=2, process=v['process'], area=area))
        state.bind(path + '/ospf_bindings', line)
        state.bind(f'routing/ospf/{(state.c.routing.ospf or []).index(process)}/areas/{(process.areas or []).index(group)}', line)
    elif rule == 'if_no_ipv4':
        prefix = '/' + path + '/ipv4/addresses'
        state.unbind(prefix)
        state.assign(item.ipv4, 'addresses', [], path + '/ipv4', line, explicit_empty=True)
    else:
        pass
    obj = item
    direct = {'if_duplex': ('ethernet.duplex', 'duplex'), 'if_negotiation': ('ethernet.negotiation', 'negotiation'), 'if_media': ('ethernet.media', 'media'), 'if_proxyarp': ('proxy_arp', 'enabled'), 'if_proxyarp_on': ('proxy_arp', 'enabled'), 'if_redirects': ('redirects', 'enabled'), 'if_redirects_on': ('redirects', 'enabled'), 'if_keepalive_off': ('keepalive_enabled', 'enabled'), 'if_ipv6_enable': ('ipv6.enabled', 'enabled'), 'if_unnumbered': ('ipv4.unnumbered_interface', 'interface'), 'if_mss': ('tcp_mss', 'mss'), 'if_mpls': ('mpls_enabled', 'enabled'), 'if_pim': ('pim_mode', 'mode'), 'if_isis': ('isis_process', 'process'), 'if_isis_network': ('isis_network_type', 'network_type'), 'if_ospf_network': ('ospf_network_type', 'network_type'), 'if_cdp_off': ('cdp_enabled', 'enabled'), 'if_directed_broadcast_off': ('directed_broadcast_enabled', 'enabled'), 'if_directed_broadcast_on': ('directed_broadcast_enabled', 'enabled')}
    if rule in direct:
        target, key = direct[rule]
        fields = target.split('.')
        owner = getattr(obj, fields[0]) if len(fields) > 1 else obj
        state.assign(owner, fields[-1], v[key], path + ('/' + fields[0] if len(fields) > 1 else ''), line, [key])
        if rule in ('if_directed_broadcast_off', 'if_directed_broadcast_on'):
            state.unbind(path + '/directed_broadcast_acl')
            obj.directed_broadcast_acl = None
    elif rule == 'if_directed_broadcast_acl':
        state.assign(obj, 'directed_broadcast_enabled', True, path, line)
        state.assign(obj, 'directed_broadcast_acl', v['acl'], path, line)
    elif rule in ('if_urpf_rx', 'if_urpf_rx_acl', 'if_urpf_rx_allow_default', 'if_urpf_rx_allow_self_ping'):
        if v['mode'] not in ('rx', 'any'):
            return
        state.assign(obj, 'urpf_enabled', True, path, line)
        state.assign(obj, 'urpf_mode', v['mode'], path, line)
        if rule == 'if_urpf_rx_acl':
            state.assign(obj, 'urpf_acl', v['acl'], path, line)
        elif rule == 'if_urpf_rx_allow_default':
            state.assign(obj, 'urpf_allow_default', True, path, line)
        elif rule == 'if_urpf_rx_allow_self_ping':
            state.assign(obj, 'urpf_allow_self_ping', True, path, line)
    elif rule in ('if_urpf_legacy', 'if_urpf_legacy_off', 'if_urpf_rx_off'):
        if rule == 'if_urpf_rx_off' and v['mode'] not in ('rx', 'any'):
            return
        enabled = rule == 'if_urpf_legacy'
        state.assign(obj, 'urpf_enabled', enabled, path, line)
        state.unbind(path + '/urpf_mode')
        state.unbind(path + '/urpf_acl')
        state.unbind(path + '/urpf_allow_default')
        state.unbind(path + '/urpf_allow_self_ping')
        obj.urpf_mode = 'rx' if enabled else None
        if enabled:
            state.bind(path + '/urpf_mode', line)
        obj.urpf_acl = None
        obj.urpf_allow_default = None
        obj.urpf_allow_self_ping = None
    elif rule == 'if_speed':
        fields = obj.ethernet.model_dump()
        fields.update(speed_mode='auto' if v['speed'] == 'auto' else 'fixed', speed_bps=None if v['speed'] == 'auto' else int(v['speed']) * 1000000)
        obj.ethernet = s.Ethernet(**fields)
        state.bind(path + '/ethernet', line, ['speed'])
    elif rule in ('if_dot1q', 'if_dot1q_lower', 'if_qinq'):
        obj.encapsulation = s.Encapsulation(kind='qinq' if 'inner_vlan' in v else 'dot1q', outer_vlan=v['vlan'], inner_vlan=v.get('inner_vlan'))
        state.bind(path + '/encapsulation', line, list(v))
    elif rule == 'if_flow':
        if v['direction'] not in ('ingress', 'egress'):
            raise ValueError('Flow direction')
        collection(obj, 'flow_directions').append(v['direction'])
        state.bind(path + '/flow_directions', line, ['direction'])
    elif rule == 'if_ospf3':
        collection(obj, 'ospf_bindings').append(s.OSPFBinding(version=3, process=v['process'], area=area_id(v['area'])))
        state.bind(path + '/ospf_bindings', line, list(v))
    elif rule == 'if_mop_off':
        field = {'enabled': 'mop_enabled', 'sysid': 'mop_sysid'}.get(v['feature'])
        if field is None:
            raise ValueError('MOP option')
        state.assign(obj, field, False, path, line, list(v))

def assignment_method(state,r):
    rule, v, line = (r['rule'], r['values'], r['source_line'])
    root = state.root(r)
    contexts = [state.nodes[n].text for n in r['context_lines']]
    def put(obj, field, value, path):
        state.assign(obj, field, value, path, line, list(v))
        for key in v:
            state.validation[line]['fields'][key] = 'validated'
    if rule in ('catalogue_dhcp4', 'catalogue_sap') or (rule == 'if_pim' and v.get('mode') == 'bsr-border'):
        if not root or root['rule'] != 'if_header' or len(contexts) != 1:
            return True
        obj = next((i for i in (state.c.interfaces or []) if i.name == root['values']['name']))
        path = f'interfaces/{(state.c.interfaces or []).index(obj)}'
        if rule == 'catalogue_dhcp4':
            if (obj.ipv4.addresses or []) or obj.ipv4.unnumbered_interface:
                raise ValueError('Conflicting address methods')
            if v['method'] != 'dhcp':
                raise ValueError('Unsupported assignment method')
            put(obj.ipv4, 'assignment_method', 'dhcp', path + '/ipv4')
        elif rule == 'catalogue_sap':
            put(obj, 'sap_listen_enabled', v['enabled'], path)
        else:
            put(obj, 'pim_bsr_border', True, path)
        return True



def declare(state,r):
    rule,v,line=r['rule'],r['values'],r['source_line']
    if rule == 'if_header':
        name = v['name']
        previous = next((entry for entry in state.c.interfaces or [] if entry.name == name), None)
        if previous is not None:
            path = f'interfaces/{state.c.interfaces.index(previous)}'
            state.entities[line] = path
            # Bind the stanza to its existing identity. Earlier interface
            # fields and their provenance remain untouched.
            state.consumed[line].update(v)
            state.mapped.add(line)
            return True
        lower = name.lower()
        kind = 'subinterface' if '.' in name else 'loopback' if lower.startswith('loopback') else 'other' if lower.startswith(('vlan', 'bvi')) else 'lag' if lower.startswith('port-channel') else 'tunnel' if lower.startswith('tunnel') else 'physical'
        item = s.Interface(name=name, kind=kind)
        if kind == 'subinterface':
            item.parent_interface, suffix = name.rsplit('.', 1)
            item.subinterface_index = int(suffix)
        collection(state.c, 'interfaces').append(item)
        path = f'interfaces/{len((state.c.interfaces or [])) - 1}'
        state.entities[line] = path
        state.bind(path + '/name', line)
        state.bind(path + '/kind', line)
        if item.parent_interface:
            state.bind(path + '/parent_interface', line)
            state.bind(path + '/subinterface_index', line)
        return True
    return False


def resolve(state, record):
    authentication.interface(state, record)
