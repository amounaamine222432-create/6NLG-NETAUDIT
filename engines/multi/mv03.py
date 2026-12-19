"""MV03: conservative static adapters. No inferred absence or audit promotion."""
import argparse, hashlib, ipaddress, json, re, shlex
from pathlib import Path
from reference.router_contract_v1 import RouterContractV1

def tok(s): return shlex.split(s, comments=False, posix=True)
def detect(text):
    j=any(re.match(r'^\s*set (system|version|interfaces|protocols|routing-options|security)(?=\s|$)',l) for l in text.splitlines())
    f=any(re.match(r'^\s*config (system|firewall|router|vpn|vdom)\b',l) for l in text.splitlines())
    if j==f: raise ValueError('Format ambigu ou non supporté')
    return 'juniper' if j else 'fortinet'
def parse_j(text):
    records=[]; issues=[]; inactive=[]
    for n,l in enumerate(text.splitlines(),1):
        l=l.strip()
        if not l or l.startswith('#'): continue
        try: t=tok(l)
        except ValueError: issues.append((n,'TOKENIZATION'));continue
        if len(t)>1 and t[0]=='set': records.append((n,t[1:]))
        elif len(t)>1 and t[0]=='deactivate': inactive.append(t[1:])
        else: issues.append((n,'UNSUPPORTED_STATEMENT'))
    # Exclude inactive paths, even if deactivate occurs after set.
    records=[(n,t) for n,t in records if not any(t[:len(p)]==p for p in inactive)]
    return records,issues

def parse_f(text):
    records=[]; stack=[]; issues=[]; version=None
    for n,l in enumerate(text.splitlines(),1):
        l=l.strip()
        if not l:continue
        if l.startswith('#'):
            m=re.match(r'#config-version=[^-]+-(\d+\.\d+\.\d+)-',l)
            if m:version=m.group(1)
            continue
        try:t=tok(l)
        except ValueError:issues.append((n,'TOKENIZATION'));continue
        k=t[0]
        if k=='config' and len(t)>1:stack.append(('config',' '.join(t[1:])))
        elif k=='edit' and len(t)==2 and stack and stack[-1][0]=='config':stack.append(('edit',t[1]))
        elif k=='next' and stack and stack[-1][0]=='edit':stack.pop()
        elif k=='end' and stack and stack[-1][0]=='config':stack.pop()
        elif k in ('set','unset') and len(t)>1 and stack:records.append((n,tuple(stack),k,t[1],t[2:]))
        else:issues.append((n,'UNSUPPORTED_OR_UNBALANCED'))
    if stack:issues.append((0,'UNCLOSED_BLOCK'))
    return records,issues,version

def base(v):return dict(contract_version='1.0.0',device={'vendor':v},system={},interfaces=None,interface_aggregations=None,network_instances=None,routing={},routing_policies={},security={},nat={},vpn={},qos={},mpls={},multicast={},pki={},extensions={})
class Mapper:
    def __init__(self,v):self.d=base(v);self.refs={};self.issues=[];self.ifaces={};self.conflicts=set()
    def put(self,path,value,n):
        key='.'.join(path);o=self.d
        for p in path[:-1]:o=o.setdefault(p,{})
        if key in self.conflicts:return
        if path[-1] in o and o[path[-1]]!=value:
            o[path[-1]]=None;self.conflicts.add(key);self.issues.append((n,'CONFLICT:'+key))
        else:o[path[-1]]=value
        self.refs.setdefault(key,[]).append(n)
    def interface(self,name,kind):return self.ifaces.setdefault(name,{'name':name,'kind':kind})
    def ifaceput(self,name,kind,field,value,n):
        i=self.interface(name,kind);key='interfaces.'+name+'.'+field
        if key in self.conflicts:return
        if field in i and i[field]!=value:i[field]=None;self.conflicts.add(key);self.issues.append((n,'CONFLICT:'+key))
        else:i[field]=value
        self.refs.setdefault(key,[]).append(n)
    def address(self,name,kind,s,n):
        a=ipaddress.ip_interface(s);i=self.interface(name,kind);k='ipv'+str(a.version);v=i.setdefault(k,{});lst=v.setdefault('addresses',[]);item={'address':str(a.ip),'prefix_length':a.network.prefixlen}
        if item not in lst:lst.append(item)
        if a.version==4:v['assignment_method']='static'
        self.refs.setdefault('interfaces.'+name+'.'+k+'.addresses',[]).append(n)
    def append(self,path,item,n):
        o=self.d
        for p in path[:-1]:o=o.setdefault(p,{})
        lst=o.setdefault(path[-1],[])
        if item not in lst:lst.append(item)
        self.refs.setdefault('.'.join(path),[]).append(n)
    def finish(self):
        self.d['interfaces']=list(self.ifaces.values()) or None
        return RouterContractV1.model_validate(self.d).model_dump(mode='json')
def juniper(text):
    rec,issues=parse_j(text);m=Mapper('juniper'); m.d['device']['platform']='junos'; unm=[]; areas={}; asn=None; peers={}; users={}; comm={}
    for n,t in rec:
        try:
            s=t[:3]; tail=t[3:]; p=m.put
            if t[0]=='version' and len(t)==2:p(['device','software_version'],t[1],n)
            elif t[:2]==['system','host-name'] and len(t)==3:p(['system','identity','hostname'],t[2],n)
            elif t[:2]==['system','domain-name'] and len(t)==3:p(['system','identity','domain_name'],t[2],n)
            elif s==['system','services','ssh']:
                p(['system','management','ssh','enabled'],True,n)
                if len(t)==5 and t[3]=='protocol-version' and t[4] in ('v1','v2'):p(['system','management','ssh','version'],int(t[4][1]),n)
                elif len(t)==5 and t[3]=='connection-limit':p(['system','management','ssh','session_limit'],int(t[4]),n)
                elif tail:unm.append((n,'SSH_OPTION'))
            elif s==['system','services','telnet']:p(['system','management','telnet','enabled'],True,n)
            elif s==['system','services','web-management'] and len(t)>3 and t[3] in ('http','https'):p(['system','management',t[3],'enabled'],True,n)
            elif s==['system','ntp','server'] and len(t)>=4:m.append(['system','ntp','servers'],{'address':t[3],'association_type':'server'},n);p(['system','ntp','enabled'],True,n)
            elif t[:2]==['system','name-server'] and len(t)>=3:m.append(['system','dns','servers'],str(ipaddress.ip_address(t[2])),n)
            elif s==['system','syslog','host'] and len(t)>=4:m.append(['system','logging','destinations'],{'address':t[3]},n);p(['system','logging','enabled'],True,n)
            elif t[:4]==['system','login','password','minimum-length'] and len(t)==5:p(['system','aaa','password_policy','minimum_length'],int(t[4]),n)
            elif t[:3]==['system','login','user'] and len(t)>=5:
                u=users.setdefault(t[3],{'username':t[3]});m.refs.setdefault('system.aaa.local_users',[]).append(n)
                if t[4]=='authentication' and len(t)>=7 and t[5] in ('encrypted-password','ssh-rsa','ssh-ed25519','ssh-ecdsa','plain-text-password-value'):u['credential_configured']=True;u['credential_type']=t[5]
                else:unm.append((n,'USER_OPTION'))
            elif t[:2]==['snmp','community'] and len(t)>=3:
                p(['system','snmp','enabled'],True,n);c=comm.setdefault(t[2],{'identifier_redacted':True,'weak_default_name':t[2] in ('public','private'),'default_name_classification_verified':True});m.refs.setdefault('system.snmp.communities',[]).append(n)
                if t[2] in ('public','private'):c['weak_default_kind']=t[2]
                if len(t)==5 and t[3]=='authorization' and t[4] in ('read-only','read-write'):c['access']={'read-only':'ro','read-write':'rw'}[t[4]]
                else:unm.append((n,'SNMP_OPTION'))
            elif t[0]=='interfaces' and len(t)>=3:
                name=t[1];kind='loopback' if name.startswith('lo') else 'physical';z=t[2:]
                if z[0]=='unit' and len(z)>=2:
                    name+='.'+z[1];kind='loopback' if kind=='loopback' else 'subinterface';i=m.interface(name,kind);i['parent_interface']=t[1];i['subinterface_index']=int(z[1]);z=z[2:]
                if z==['disable']:m.ifaceput(name,kind,'admin_enabled',False,n)
                elif len(z)==2 and z[0]=='description':m.ifaceput(name,kind,'description',z[1],n)
                elif len(z)==2 and z[0]=='mtu':m.ifaceput(name,kind,'mtu',int(z[1]),n)
                elif len(z)>=4 and z[:3] in (['family','inet','address'],['family','inet6','address']):m.address(name,kind,z[3],n)
                elif len(z)==5 and z[:3]==['family','inet','filter'] and z[3] in ('input','output'):m.ifaceput(name,kind,'acl_ingress' if z[3]=='input' else 'acl_egress',[z[4]],n)
                else:m.interface(name,kind);unm.append((n,'INTERFACE_OPTION'))
            elif t[:3]==['routing-options','static','route'] and len(t)==6 and t[4]=='next-hop':m.append(['routing','static_routes'],{'destination':str(ipaddress.ip_network(t[3],strict=True)),'next_hop':str(ipaddress.ip_address(t[5]))},n)
            elif t[:2]==['routing-options','autonomous-system'] and len(t)==3:asn=int(t[2]);m.refs.setdefault('routing.bgp.local_as',[]).append(n)
            elif t[:3]==['protocols','ospf','area'] and len(t)==6 and t[4]=='interface':areas.setdefault(t[3],set()).add(t[5]);m.refs.setdefault('routing.ospf',[]).append(n)
            elif t[:3]==['protocols','bgp','group'] and len(t)>=6 and t[4]=='neighbor':
                u=peers.setdefault(t[5],{'peer':t[5],'inherited_group':t[3]});m.refs.setdefault('routing.bgp.neighbors',[]).append(n)
                if len(t)==8 and t[6]=='peer-as':u['remote_as']=int(t[7])
                elif len(t)>6:unm.append((n,'BGP_OPTION'))
            else:unm.append((n,'NO_MAPPING'))
        except (ValueError,IndexError) as e:issues.append((n,'INVALID_VALUE'))
    if users:m.d['system'].setdefault('aaa',{})['local_users']=list(users.values())
    if comm:m.d['system'].setdefault('snmp',{})['communities']=list(comm.values())
    if areas:m.d['routing']['ospf']=[{'identifier':'junos-default-ospf','version':2,'areas':[{'area_id':a,'interfaces':sorted(v)} for a,v in sorted(areas.items())]}]
    if asn is not None:m.d['routing']['bgp']=[{'local_as':asn,'neighbors':list(peers.values()) or None}]
    elif peers:issues.append((0,'BGP_LOCAL_AS_UNKNOWN'))
    return m,issues,unm,len(rec)

def fortinet(text):
    rec,issues,version=parse_f(text);m=Mapper('fortinet');m.d['device']['platform']='fortios';unm=[]; blocks={}
    if version:m.d['device']['software_version']=version;m.refs['device.software_version']=[1]
    for n,path,k,key,v in rec:
        # Multiple VDOMs cannot safely be flattened into the current contract.
        if any(x==('config','vdom') for x in path):unm.append((n,'VDOM_SCOPE_UNMAPPED'));continue
        b=blocks.setdefault(path,{})
        if k=='unset':b.pop(key,None);unm.append((n,'UNSET_DEFAULT_UNKNOWN'));continue
        b[key]=(n,v)
    for path,b in blocks.items():
        cfg=path[0][1]; name=path[1][1] if len(path)==2 and path[1][0]=='edit' else None
        def get(k):return b.get(k,(0,[]))[1]
        def line(k):return b[k][0]
        used=set();p=m.put
        try:
            if cfg=='system global' and len(path)==1:
                if get('hostname'):p(['system','identity','hostname'],get('hostname')[0],line('hostname'));used.add('hostname')
                # admin-telnet is not equivalent to interface allowaccess.
            elif cfg=='system dns' and len(path)==1:
                for k in ('primary','secondary'):
                    if get(k):m.append(['system','dns','servers'],str(ipaddress.ip_address(get(k)[0])),line(k));used.add(k)
            elif cfg=='system ntp' and len(path)==1 and get('ntpsync') in (['enable'],['disable']):p(['system','ntp','enabled'],get('ntpsync')==['enable'],line('ntpsync'));used.add('ntpsync')
            elif cfg=='system password-policy' and len(path)==1 and get('minimum-length') and get('status')==['enable']:p(['system','aaa','password_policy','minimum_length'],int(get('minimum-length')[0]),line('minimum-length'));used.update(('minimum-length','status'))
            elif cfg=='system interface' and name:
                kind={'physical':'physical','loopback':'loopback','aggregate':'lag','tunnel':'tunnel','vlan':'subinterface'}.get((get('type') or [''])[0],'unknown');m.interface(name,kind)
                if get('type') and kind!='unknown':used.add('type')
                if get('ip') and len(get('ip'))==2 and get('ip')[0]!='0.0.0.0' and get('mode')!=['dhcp']:m.address(name,kind,'/'.join(get('ip')),line('ip'));used.add('ip')
                if get('status') in (['up'],['down']):m.ifaceput(name,kind,'admin_enabled',get('status')==['up'],line('status'));used.add('status')
                if get('description'):m.ifaceput(name,kind,'description',' '.join(get('description')),line('description'));used.add('description')
                if get('allowaccess'):
                    for service in ('ssh','telnet','http','https'):
                        if service in get('allowaccess'):p(['system','management',service,'enabled'],True,line('allowaccess'))
                    used.add('allowaccess')
                if get('mode')==['dhcp']:m.interface(name,kind)['ipv4']={'assignment_method':'dhcp'};used.add('mode');m.refs.setdefault('interfaces.'+name+'.ipv4.assignment_method',[]).append(line('mode'))
            elif cfg=='system admin' and name:
                u={'username':name};
                if get('password'):u['credential_configured']=True;u['credential_type']='encrypted' if get('password')[0]=='ENC' else 'configured';used.add('password')
                m.append(['system','aaa','local_users'],u,next(iter(b.values()))[0])
            elif cfg=='system snmp sysinfo' and len(path)==1 and get('status') in (['enable'],['disable']):p(['system','snmp','enabled'],get('status')==['enable'],line('status'));used.add('status')
            elif cfg=='router static' and name and len(get('dst'))==2 and get('gateway') and get('status')!=['disable']:
                r={'destination':str(ipaddress.ip_network('/'.join(get('dst')),strict=True)),'next_hop':str(ipaddress.ip_address(get('gateway')[0]))};used.update(('dst','gateway'))
                if get('device'):r['outgoing_interface']=get('device')[0];used.add('device')
                if get('distance'):r['admin_distance']=int(get('distance')[0]);used.add('distance')
                m.append(['routing','static_routes'],r,line('dst'))
            elif cfg=='router bgp' and len(path)==1 and get('as'):
                m.append(['routing','bgp'],{'local_as':int(get('as')[0])},line('as'));used.add('as')
            elif cfg=='vpn ipsec phase1-interface' and name:
                v={'identifier':name,'technology':'ipsec'}
                if get('remote-gw'):v['remote_endpoint']=str(ipaddress.ip_address(get('remote-gw')[0]));used.add('remote-gw')
                if get('interface'):v['local_source_interface']=get('interface')[0];used.add('interface')
                m.append(['vpn','tunnels'],v,next(iter(b.values()))[0])
        except (ValueError,IndexError):issues.append((next(iter(b.values()))[0],'INVALID_VALUE'))
        for k,(n,v) in b.items():
            if k not in used:unm.append((n,'NO_MAPPING'))
    return m,issues,unm,len(rec)

def run(text):
    vendor=detect(text);m,issues,unmapped,count=(juniper if vendor=='juniper' else fortinet)(text)
    if any(reason in ('UNCLOSED_BLOCK','UNSUPPORTED_OR_UNBALANCED','TOKENIZATION') for _,reason in issues): raise ValueError('Structure de configuration non qualifiée; corriger le fichier avant normalisation')
    ir=m.finish();return ir,{'vendor':vendor,'source_sha256':hashlib.sha256(text.encode()).hexdigest(),'parsed_statements':count,'mapped_field_paths':len(m.refs),'mapped_line_numbers':sorted({n for ns in m.refs.values() for n in ns}), 'field_sources':m.refs,'parse_issues':issues+m.issues,'unmapped_statements':unmapped,'completeness':'NOT_ATTESTED','audit_ready':False,'operational_evidence':False,'absence_inference':False,'status':'PARTIAL_MAPPING'}
def main():
    p=argparse.ArgumentParser();p.add_argument('config',type=Path);p.add_argument('--out',type=Path,required=True);a=p.parse_args();ir,diag=run(a.config.read_text(encoding='utf-8-sig'));a.out.mkdir(parents=True,exist_ok=True)
    for n,x in [('normalized.json',ir),('diagnostics.json',diag)]: (a.out/n).write_text(json.dumps(x,indent=2,ensure_ascii=False)+'\n')
    print(json.dumps({k:diag[k] for k in ('vendor','parsed_statements','mapped_field_paths','status')},ensure_ascii=False))
if __name__=='__main__':main()
