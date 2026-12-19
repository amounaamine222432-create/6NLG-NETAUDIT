"""Hierarchical evidence union; not an IOS command interpreter or deployment tool."""
from dataclasses import dataclass, field
import re, hashlib, ipaddress
from copy import deepcopy

@dataclass
class Node:
    text: str
    source: str
    line: int
    children: list = field(default_factory=list)
    opaque: bool = False

BLOCK = re.compile(r'^(?:interface \S+|line (?:con|console|aux|tty|vty) \d+(?: \d+)?|router \S+(?: .+)?|key chain \S+|key \d+|ip access-list (?:standard|extended) \S+|ipv6 access-list \S+|route-map \S+ (?:permit|deny) \d+|(?:vrf definition|ip vrf) \S+|address-family .+|af-interface \S+|(?:class-map|policy-map)(?: .+)|class \S+|crypto (?:isakmp policy|ipsec profile|map) .+|ip dhcp pool \S+)$',re.I)
END = {'exit','exit-address-family','exit-af-interface','exit-peer-policy','exit-peer-session'}
def parse(text,source):
    root=Node('',source,0); stack=[(-1,root)]; lines=text.splitlines(); i=0; ended=False
    while i<len(lines):
        raw=lines[i]; i+=1; s=raw.strip(); num=i
        if any(ord(c)<32 for c in raw): raise ValueError(f'{source}:{num}: control character/tab')
        if not s or s.startswith('!'): continue
        if ended: raise ValueError(f'{source}:{num}: content after end')
        if s=='end':
            if raw.startswith(' '): raise ValueError(f'{source}:{num}: indented end')
            ended=True; continue
        if s in END:
            # Explicit exits close the matching context (indentation remains authoritative).
            target={'exit-address-family':'address-family ','exit-af-interface':'af-interface ','exit-peer-policy':'template peer-policy ','exit-peer-session':'template peer-session '}.get(s)
            if target:
                while len(stack)>1 and not stack[-1][1].text.startswith(target): stack.pop()
                if len(stack)==1: raise ValueError(f'{source}:{num}: unmatched exit')
                stack.pop()
            elif len(stack)>1:
                while len(stack)>1 and stack[-1][0]>=len(raw)-len(raw.lstrip(' ')): stack.pop()
                if len(stack)>1: stack.pop()
            continue
        if re.match(r'^(?:configure terminal|conf t|do |show |write |copy |reload|debug |clear |Building configuration|Current configuration)',s,re.I): raise ValueError(f'{source}:{num}: not a configuration snapshot')
        indent=len(raw)-len(raw.lstrip(' '))
        while stack[-1][0]>=indent: stack.pop()
        parent=stack[-1][1]
        if indent and parent is root: raise ValueError(f'{source}:{num}: orphan indentation')
        # Preserve banner payload byte-for-byte except line ending.
        m=re.match(r'^banner\s+(\S+)\s+(.+)$',s)
        if m:
            payload=m[2]; delim='^C' if payload.startswith('^C') else payload[0]
            if delim[0].isalnum(): raise ValueError(f'{source}:{num}: unknown banner delimiter')
            tail=payload[len(delim):]; content=[s]
            while delim not in tail:
                if i>=len(lines): raise ValueError(f'{source}:{num}: unterminated banner')
                tail=lines[i]; content.append(tail); i+=1
            if tail.split(delim,1)[1].strip(): raise ValueError(f'{source}:{num}: text after banner delimiter')
            node=Node('\n'.join(content),source,num,opaque=True)
        else: node=Node(s,source,num)
        parent.children.append(node); stack.append((indent,node))
    return root

# Command identity is context-dependent. Unknown syntax is never silently accepted
# as compatible supplementary evidence. Patterns are extensible, not device-specific.
SINGLE = r'hostname|version|aaa new-model|ip domain-name|ip ssh (?:version|time-out|authentication-retries)|cdp run|ip bootp server|service dhcp|ip identd|service tcp-keepalives-(?:in|out)|service pad|ip source-route|service password-encryption|logging (?:on|console|trap|buffered|source-interface)|ntp (?:authenticate|source)|ip tftp source-interface|ip (?:tacacs|radius) source-interface|enable secret|description|shutdown|exec|exec-timeout|transport input|transport output|login authentication|login|privilege level|ip address|ipv6 enable|ip verify unicast source reachable-via|switchport mode|switchport access vlan|vrf forwarding|ip vrf forwarding|authentication key-chain|authentication mode|ip rip authentication (?:key-chain|mode)|key-string|accept-lifetime|send-lifetime|router-id|bgp router-id|passive-interface default|auto-summary|service timestamps (?:debug|log)|snmp-server enable traps snmp|snmp-server|ip ospf authentication|ip nat (?:inside|outside)|encapsulation|mtu|ip mtu|bandwidth|speed|duplex'
KEYED=[(r'aaa (?:authentication|authorization|accounting) \S+ \S+','aaa'),(r'username \S+','user'),(r'snmp-server community \S+','community'),(r'snmp-server (?:host|group|user) \S+','snmp'),(r'ntp (?:server|peer|authentication-key|trusted-key) \S+','ntp'),(r'logging host \S+','logging'),(r'access-class \S+ (?:in|out)','access-class'),(r'ip access-group \S+ (?:in|out)','access-group'),(r'ip authentication (?:key-chain|mode) eigrp \d+','eigrp'),(r'ip ospf message-digest-key \d+','ospf-key'),(r'area \S+ authentication','ospf-area'),(r'neighbor \S+ (?:remote-as|password|update-source|activate|shutdown|description|peer-group)','neighbor'),(r'network \S+(?: \S+)?(?: area \S+)?','network'),(r'access-list \d+','ordered-acl')]
def identity(n,path):
    s=n.text; t=s.split('\n',1)[0]; neg=t.startswith('no '); bare=t[3:] if neg else t
    if neg and BLOCK.fullmatch(bare): return None
    if n.children or (BLOCK.fullmatch(t) and not neg):
        if not BLOCK.fullmatch(t): return None
        if t.startswith('line '):
            a=t.split(); a[1]='console' if a[1]=='con' else a[1]; lo,hi=int(a[2]),int(a[-1]); return f'block:line {a[1]} {lo} {hi}' if lo<=hi else None
        if t.startswith('interface '): return 'block:interface '+iface(t.split()[1])
        if t.startswith('route-map '): return 'block:route-map '+t.split()[1]+' '+str(int(t.split()[-1]))
        if t.startswith('ip access-list '): return 'block:ip access-list '+t.split()[-1]
        if t.startswith(('ip vrf ','vrf definition ')): return 'block:vrf '+t.split()[-1]
        return 'block:'+t
    if t.startswith('banner '): return 'banner:'+t.split()[1]
    # Historical offline corpus contains an RSA generation directive, not proof of installed keys.
    if not path and re.fullmatch(r'crypto key generate rsa general-keys modulus \d+',t): return 'single:rsa-generation-directive'
    # Ordered ACLs: explicit sequence IDs only; unnumbered entries require review.
    if path and path[-1].startswith(('block:ip access-list','block:ipv6 access-list')):
        m=re.match(r'^(\d+)\s+',bare); return 'acl-seq:'+str(int(m[1])) if m else None
    if re.match(r'^ip address .* secondary$',bare): return 'secondary:'+bare.split()[2]
    if re.match(r'^login(?: |$)',bare):return 'single:login'
    if bare.startswith('ip nat inside') or bare.startswith('ip nat outside'):
        if bare in ('ip nat inside','ip nat outside'): return 'single:ip nat direction'
        return None
    # Direction is the identity, not the ACL name.
    m=re.fullmatch(r'(?:ip access-group|access-class) \S+ (in|out)(?: .*)?',bare)
    if m: return 'direction:'+bare.split()[0]+(' access-group' if bare.startswith('ip ') else '')+':'+m[1]
    for pattern,kind in KEYED:
        m=re.match('^(?:'+pattern+r')(?:\s|$)',bare)
        if m:
            if kind=='ordered-acl': return None
            if kind=='network':
                a=bare.split(); return 'network:'+ ' '.join(a[1:3] if len(a)>2 and a[2]!='area' else a[1:2])
            return kind+':'+m[0].strip()
    m=re.match('^(?:'+SINGLE+r')(?:\s|$)',bare)
    if m:
        # Generic snmp-server prefix must not swallow unknown commands.
        if m[0].strip()=='snmp-server' and bare!='snmp-server': return None
        return 'single:'+m[0].strip()
    return None

def iface(s):
    m=re.fullmatch(r'(Gi|GigabitEthernet|Fa|FastEthernet|Te|TenGigabitEthernet|Lo|Loopback|Tu|Tunnel|Eth|Ethernet|Po|Port-channel|Se|Serial)([0-9./:]+)',s,re.I)
    if not m:return s.lower()
    aliases={'gi':'gigabitethernet','fa':'fastethernet','te':'tengigabitethernet','lo':'loopback','tu':'tunnel','eth':'ethernet','po':'port-channel','se':'serial'}
    return aliases.get(m[1].lower(),m[1].lower())+m[2]
def line_range(key):
    if not key or not key.startswith('block:line '): return None
    a=key.split(); return a[1],int(a[2]),int(a[-1])
def validate_new(n,path):
    t=n.text.split('\n',1)[0]; bare=t.removeprefix('no '); neg=t.startswith('no ')
    if t.startswith('line ') and line_range(identity(n,path)) is None:return False
    if t.startswith('crypto key generate rsa'):
        m=re.fullmatch(r'crypto key generate rsa general-keys modulus (\d+)',t)
        return not path and bool(m) and 360<=int(m[1])<=4096
    if bare.startswith('ip ssh '):
        m=re.fullmatch(r'ip ssh (version|time-out|authentication-retries)(?: (\d+))?',bare)
        if not m:return False
        if neg:return m[2] is None
        if m[2] is None:return False
        lo,hi={'version':(1,2),'time-out':(1,120),'authentication-retries':(0,5)}[m[1]]
        if not lo<=int(m[2])<=hi:return False
    if bare.startswith('exec-timeout') and not neg:
        m=re.fullmatch(r'exec-timeout (\d+)(?: (\d+))?',bare)
        if not m or int(m[2] or 0)>59:return False
    if re.match(r'^(hostname|version|ip domain-name)(?: |$)',bare) and path and not (bare.startswith('version ') and path[-1]=='block:router rip'):return False
    if not path and re.match(r'^(exec-timeout|transport input|transport output|login|shutdown|ip address|key-string|authentication mode)(?: |$)',bare):return False
    if path and bare.startswith(('ip ssh ','aaa new-model','hostname ','cdp run')):return False
    return True

def atomic_standard_acl(n):
    """Recognize a new unnumbered IPv4 standard ACL as an ordered, indivisible block.
    No merging into an existing unnumbered ACL; no inferred ordering or completeness.
    """
    if not re.fullmatch(r'ip access-list standard \S+',n.text) or not n.children:return False
    for child in n.children:
        if child.children or child.opaque:return False
        m=re.fullmatch(r'(?:permit|deny) (any|host \S+|\S+(?: \S+)?)(?: log)?',child.text)
        if not m:return False
        # Strip the optional log explicitly; the operand pattern can otherwise consume it.
        parts=child.text.split()[1:]
        if parts[-1]=='log':parts.pop()
        if parts==['any']:continue
        if parts and parts[0]=='host':
            if len(parts)!=2:return False
            parts=parts[1:]
        if len(parts) not in (1,2):return False
        try:
            for value in parts:ipaddress.IPv4Address(value)
        except ValueError:return False
    return True

def digest(n): return hashlib.sha256(n.text.encode()).hexdigest()
def same(a,b): return a.text==b.text and len(a.children)==len(b.children) and all(same(x,y) for x,y in zip(a.children,b.children))
def render(root):
    out=[]
    def visit(n,depth):
        if n.opaque: out.append(' '*depth+n.text)
        else: out.append(' '*depth+n.text)
        for child in n.children: visit(child,depth+1)
        if n.text.startswith('af-interface ') and n.children: out.append(' '*(depth+1)+'exit-af-interface')
        if n.text.startswith('address-family ') and n.children: out.append(' '*(depth+1)+'exit-address-family')
    for n in root.children: visit(n,0);out.append('!')
    return '\n'.join(out+['end'])+'\n'

def merge(initial,supplements):
    root=parse(initial,'initial'); events=[]; conflicts=[]
    if isinstance(supplements,str): supplements=[supplements]
    def record(action,n,path,old=None):
        row={'action':action,'source':n.source,'line':n.line,'path':list(path),'sha256':digest(n)}
        if old:row.update(existing_source=old.source,existing_line=old.line,existing_sha256=digest(old))
        (conflicts if action in {'conflict','unsupported','overlap','ambiguous'} else events).append(row)
    def union(base,extra,path):
        for n in extra.children:
            k=identity(n,path)
            if not validate_new(n,path):record('unsupported',n,path);continue
            if n.text=='no snmp-server' or n.text.startswith('snmp-server '):
                incompatible=next((x for x in base.children if (n.text=='no snmp-server' and x.text.startswith('snmp-server ')) or (n.text.startswith('snmp-server ') and x.text=='no snmp-server')),None)
                if incompatible:record('conflict',n,path,incompatible);continue
            # No new unsupported syntax, even inside a new block.
            if k is None:
                if any(same(x,n) for x in base.children):record('identical',n,path)
                else:record('unsupported',n,path)
                continue
            matches=[x for x in base.children if identity(x,path)==k]
            r=line_range(k)
            if r:
                overlaps=[x for x in base.children if (q:=line_range(identity(x,path))) and q[0]==r[0] and max(q[1],r[1])<=min(q[2],r[2]) and identity(x,path)!=k]
                if overlaps:record('overlap',n,path,overlaps[0]);continue
            # An unknown sibling can alias a known command: fail closed on
            # contexts with unknown syntax when attempting a new addition.
            if not matches and any(identity(x,path) is None for x in base.children):
                record('ambiguous',n,path);continue
            if len(matches)>1:
                record('ambiguous',n,path,matches[0]);continue
            if matches:
                old=matches[0]
                if same(old,n):record('identical',n,path,old);continue
                if k.startswith(('block:ip access-list','block:ipv6 access-list')) and any(identity(x,path+(k,)) is None for x in old.children+n.children):
                    record('ambiguous',n,path,old);continue
                if k.startswith('block:') and (old.children or n.children) and (old.text==n.text or k.startswith(('block:interface','block:line '))):
                    union(old,n,path+(k,));continue
                record('conflict',n,path,old);continue
            if k.startswith('acl-seq:'):
                seq=int(k.split(':')[1]); others=[int(q.split(':')[1]) for x in base.children if (q:=identity(x,path)) and q.startswith('acl-seq:')]
                if others and seq<=max(others):record('ambiguous',n,path);continue
            if k.startswith('block:') and atomic_standard_acl(n):
                base.children.append(deepcopy(n));record('added',n,path)
                for child in n.children:record('added',child,path+(k,))
                continue
            if k.startswith('block:'):
                new=Node(n.text,n.source,n.line,opaque=n.opaque)
                union(new,n,path+(k,));base.children.append(new)
            else:base.children.append(n)
            record('added',n,path)
    for i,s in enumerate(supplements,1):union(root,parse(s,f'supplement:{i}'),())
    # Never produce a usable merged file on unresolved conflicts.
    changed=any(e['action']=='added' for e in events)
    def check_opaque(node,path=()):
        for n in node.children:
            k=identity(n,path)
            if n.children and k is None: record('unsupported',n,path)
            check_opaque(n,path+((k or 'unknown'),))
    if changed: check_opaque(root)
    output=None if conflicts else render(root) if changed else initial
    if output is not None and not same(root,parse(output,'initial')):
        record('ambiguous',root,());output=None
    return {'merged':output,'events':events,'conflicts':conflicts}
