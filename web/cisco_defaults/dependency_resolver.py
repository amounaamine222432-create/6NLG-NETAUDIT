"""Read-only dependency observations. Coverage is independently attested by caller.
No CIS verdicts, no default activation, no secret material in output.
"""
from dataclasses import dataclass, asdict
from .context import AuditContext

@dataclass(frozen=True)
class DependencyObservation:
    dependency: str
    status: str
    reason: str
    automatic_application: bool = False
    def to_dict(self): return asdict(self)

def observe_dependency(ir, context, *, dependency, scope, inventory_verified=False):
    if not isinstance(context, AuditContext): raise TypeError('Expected AuditContext')
    if type(inventory_verified) is not bool: raise TypeError('Expected bool')
    if hasattr(ir, 'model_dump'): ir=ir.model_dump(mode='json')
    if not isinstance(ir,dict) or not isinstance(scope,dict): raise TypeError('Expected mappings')
    def out(status,reason): return DependencyObservation(dependency,status,reason)
    def missing(reason): return out('BROKEN' if inventory_verified else 'UNKNOWN',reason)
    def rows(obj,key):
        v=obj.get(key)
        if v is None: return []
        if not isinstance(v,list) or any(not isinstance(x,dict) for x in v): raise ValueError
        return v
    def find(items,**keys):
        hits=[x for x in items if all(type(x.get(k)) is type(v) and x.get(k)==v for k,v in keys.items())]
        if len(hits)>1: raise ValueError
        return hits[0] if hits else None
    def name(key):
        v=scope[key]
        if not isinstance(v,str) or not v.strip(): raise ValueError
        return v
    def number(key):
        v=scope[key]
        if type(v) is not int or v<1: raise ValueError
        return v
    def secret(obj):
        v=obj.get('secret_configured')
        if v is True: return out('SATISFIED','SECRET_PRESENCE_ATTESTED_IN_IR')
        if v is False: return out('BROKEN','SECRET_ABSENT')
        return out('UNKNOWN','SECRET_PRESENCE_UNKNOWN')
    if context.conflicts: return out('UNKNOWN','CONTEXT_CONFLICT')
    try:
        system=ir.get('system') or {}; routing=ir.get('routing') or {}; aaa=system.get('aaa') or {}; ntp=system.get('ntp') or {}
        if dependency=='snmp_acl':
            ref=name('acl'); acl=find(rows(ir.get('security') or {},'acls'),name=ref)
            if acl is None: return missing('ACL_NOT_OBSERVED')
            if acl.get('family') not in ('ipv4','ipv6'): return out('UNKNOWN','ACL_FAMILY_UNKNOWN')
            return out('SATISFIED','ACL_REFERENCE_RESOLVED_ONLY')
        if dependency=='snmp_group':
            group=find(rows(system.get('snmp') or {},'groups'),name=name('group'))
            return out('SATISFIED','GROUP_REFERENCE_RESOLVED_ONLY') if group is not None else missing('GROUP_NOT_OBSERVED')
        if dependency in ('ntp_key','ntp_trusted_key'):
            kid=number('key_id'); key=find(rows(ntp,'authentication_keys'),key_id=kid)
            if key is None: return missing('NTP_KEY_NOT_OBSERVED')
            s=secret(key)
            if s.status!='SATISFIED': return s
            if dependency=='ntp_trusted_key':
                ids=ntp.get('trusted_key_ids')
                if ids is not None and (not isinstance(ids,list) or any(type(x) is not int for x in ids)): raise ValueError
                if kid not in (ids or []): return missing('TRUSTED_KEY_NOT_OBSERVED')
            return out('SATISFIED','NTP_KEY_REFERENCE_RESOLVED')
        if dependency=='source_interface':
            interface=find(rows(ir,'interfaces'),name=name('interface'))
            if interface is None: return missing('INTERFACE_NOT_OBSERVED')
            require_loopback=scope.get('require_loopback',True)
            if type(require_loopback) is not bool: raise ValueError
            kind=interface.get('kind')
            if require_loopback and kind in (None,'unknown'): return out('UNKNOWN','INTERFACE_KIND_UNKNOWN')
            if require_loopback and kind!='loopback': return out('BROKEN','INTERFACE_NOT_LOOPBACK')
            addresses=rows(interface.get('ipv4') or {},'addresses')
            if not addresses: return missing('IPV4_ADDRESS_NOT_OBSERVED')
            return out('SATISFIED','INTERFACE_AND_IPV4_ADDRESS_OBSERVED')
        if dependency=='routing_key_chain':
            chain=find(rows(routing,'key_chains'),name=name('chain'))
            if chain is None: return missing('KEY_CHAIN_NOT_OBSERVED')
            keys=rows(chain,'keys')
            if not keys: return missing('KEYS_NOT_OBSERVED')
            ids=[k.get('identifier') for k in keys]
            if any(type(i) is not int or i<0 for i in ids) or len(set(ids))!=len(ids): raise ValueError
            if any(k.get('secret_configured') is False for k in keys): return out('BROKEN','KEY_WITHOUT_SECRET')
            if any(k.get('secret_configured') is not True for k in keys) or not inventory_verified: return out('UNKNOWN','KEY_COVERAGE_UNVERIFIED')
            return out('SATISFIED','ALL_OBSERVED_KEYS_HAVE_SECRETS')
        if dependency=='aaa_group':
            protocol=name('protocol')
            if protocol not in ('radius','tacacs'): raise ValueError
            group=find(rows(aaa,'server_groups'),name=name('group'),protocol=protocol)
            if group is None: return missing('AAA_GROUP_NOT_OBSERVED')
            refs=rows(group,'servers')
            if not refs: return missing('AAA_GROUP_MEMBERS_NOT_OBSERVED')
            uncertain=False
            for ref in refs:
                n=ref.get('name')
                if not isinstance(n,str) or not n: raise ValueError
                server=find(rows(aaa,'servers'),name=n,protocol=protocol)
                if server is None:
                    if inventory_verified: return missing('AAA_SERVER_NOT_OBSERVED')
                    uncertain=True
                elif not server.get('address'): uncertain=True
            return out('UNKNOWN','AAA_GROUP_COVERAGE_UNVERIFIED') if uncertain or not inventory_verified else out('SATISFIED','AAA_GROUP_REFERENCES_RESOLVED_ONLY')
        if dependency=='ospf_area_interface':
            p=find(rows(routing,'ospf'),identifier=name('process'),network_instance=scope.get('network_instance'),version=2)
            if p is None: return missing('OSPF_PROCESS_NOT_OBSERVED')
            area=find(rows(p,'areas'),area_id=name('area'))
            if area is None: return missing('OSPF_AREA_NOT_OBSERVED')
            iface=name('interface'); members=area.get('interfaces')
            if members is not None and (not isinstance(members,list) or any(not isinstance(x,str) for x in members)): raise ValueError
            if iface not in (members or []): return missing('OSPF_MEMBERSHIP_NOT_OBSERVED')
            return out('SATISFIED','OSPF_MEMBERSHIP_OBSERVED')
        if dependency=='bgp_peer_group':
            p=find(rows(routing,'bgp'),local_as=number('local_as'),network_instance=scope.get('network_instance'))
            if p is None: return missing('BGP_PROCESS_NOT_OBSERVED')
            if p.get('address_families'): return out('UNKNOWN','BGP_AF_SCOPE_DEFERRED')
            peer=find(rows(p,'neighbors'),peer=name('peer'))
            if peer is None: return missing('BGP_PEER_NOT_OBSERVED')
            ref=peer.get('inherited_group'); seen=set()
            if not ref: return out('UNKNOWN','NO_GROUP_REFERENCE_OBSERVED')
            while ref:
                if not isinstance(ref,str): raise ValueError
                if ref in seen: return out('UNKNOWN','GROUP_CYCLE')
                seen.add(ref); group=find(rows(p,'peer_groups'),name=ref)
                if group is None: return missing('BGP_GROUP_NOT_OBSERVED')
                ref=group.get('inherited_group')
            return out('SATISFIED','BGP_GROUP_REFERENCES_RESOLVED_ONLY')
        return out('UNKNOWN','DEPENDENCY_NOT_SUPPORTED')
    except (ValueError,TypeError,KeyError,AttributeError): return out('UNKNOWN','INVALID_OR_AMBIGUOUS_SCOPE')
