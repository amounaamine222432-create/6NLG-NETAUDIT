"""MV05 C/D: bounded, explicit synthetic LAB evidence; STRICT delegates unchanged."""
import argparse
import csv
import json
import re
from collections import Counter, defaultdict
from pathlib import Path
from mv05ab import evaluate as ab, digest, J, F
from mv03 import parse_j, parse_f, tok

ROOT = Path(__file__).resolve().parent
DEFAULTS = json.loads((ROOT/'defaults_cd.json').read_text())
SCOPES = {
    'juniper': {'system-defaults','login-inventory','services','snmp','interfaces','ntp','root-auth','archive'},
    'fortinet': {'zones','admins','interfaces','snmp','password-policy','firewall-policies','eventfilter','dnsfilter'},
}

def evaluate(text, profile=None):
    """Return unmodified RouterContractV1, diagnostics, and source-candidate rows."""
    if profile is None:
        return ab(text)
    ir,d,rows = ab(text, profile['ab'])
    vendor=d['vendor']
    scopes=profile.get('complete_scopes')
    if (profile.get('mode')!='LAB_CD' or profile.get('basis')!='synthetic_fixture_inventory'
        or profile.get('sha256')!=digest(text) or profile.get('vendor')!=vendor
        or not isinstance(scopes,list) or any(s not in SCOPES[vendor] for s in scopes)):
        raise ValueError('Invalid CD profile')
    if not d['audit_candidate_scope_ok']:
        return ir,d,rows
    by={r['id']:r for r in rows}
    prefix=J if vendor=='juniper' else F
    def emit(i, verdict, scope, lines=(), defaults=(), detail=None):
        r=by[prefix+i]
        if scope not in scopes or r['verdict']!='UNKNOWN':
            return
        r.update(previous_verdict='UNKNOWN',previous_reason=r['reason'],verdict=verdict,
                 reason='LAB_DOCUMENTED_DEFAULT' if defaults else 'LAB_CLOSED_STATIC_INVENTORY',
                 lines=sorted(set(lines)),evidence_scope=scope,evidence_sha256=digest(text),
                 qualification='LAB_SOURCE_CANDIDATE_ONLY',evaluation_layer='MV05CD',
                 evidence_defaults=[DEFAULTS[x] for x in defaults])
        if detail is not None:r['evidence_detail']=detail

    if vendor=='juniper':
        rec,issues=parse_j(text)
        if issues or any(t[0] in ('groups','routing-instances','logical-systems') or any(x in ('apply-groups','apply-groups-except') for x in t) for _,t in rec):
            return ir,d,rows
        # Do not infer defaults or completeness from inactive statements.
        if any(l.lstrip().startswith('deactivate ') for l in text.splitlines()):
            return ir,d,rows
        def hits(path):
            p=path.split()
            return [(n,t[len(p):]) for n,t in rec if t[:len(p)]==p]
        def groups(path):
            g=defaultdict(list)
            for n,t in hits(path):
                if t:g[t[0]].append((n,t[1:]))
            return g
        def field(h,k):
            p=k.split(); v=[(n,t[len(p):]) for n,t in h if t[:len(p)]==p]
            return (v[0][1] if len(v)==1 else None),[n for n,t in v]
        # Default references are release-general Junos CLI docs, with introduction
        # preceding 23.2. Only this tested release is enabled, LAB only.
        if hits('version') and [t for _,t in hits('version')]==[['23.2R1.13']]:
            for key,info in DEFAULTS.items():
                if info['vendor']!='juniper':continue
                if not hits(info['path']):
                    emit(info['rule'],info['verdict'],'system-defaults',defaults=[key],
                         detail='Omitted singleton; documented Junos CLI default under LAB assumptions')
        service_paths={'6.10.2.1':'web-management http','6.10.3.1':'xnm-clear-text',
                       '6.10.5.1':'rest http','6.10.5.7':'rest enable-explorer',
                       '6.10.6':'telnet','6.10.7':'reverse telnet','6.10.8':'ftp','6.10.9':'finger'}
        for i,path in service_paths.items():
            if not hits('system services '+path):
                emit(i,'PASS','services',detail='Forbidden configuration statement absent in attested inventory')
        if not hits('system services xnm-ssl'):
            for i in ('6.10.3.2','6.10.3.3','6.10.3.4'):emit(i,'NA','services',detail='XNM-SSL not configured')
        if not hits('system services rest'):
            for i in ('6.10.5.2','6.10.5.3','6.10.5.4','6.10.5.5','6.10.5.8','6.10.5.9','6.10.5.10'):
                emit(i,'NA','services',detail='REST not configured')
        if not hits('system services netconf'):
            for i in ('6.10.4.1','6.10.4.2'):emit(i,'NA','services',detail='NETCONF not configured')
        # Scope is configuration-only: no claim of runtime service or hardware state.
        if not hits('system services dhcp') and not hits('system services dhcp-local-server'):
            emit('6.10.10','PASS','services',detail='No configured DHCP server service')
        if not hits('system archival configuration archive-sites'):
            emit('6.2.3','NA','archive',detail='No archive destination configured; required archive rules stay open')
        roots=hits('system root-authentication')
        if roots and not any(t and t[0].startswith('ssh-') for _,t in roots):
            emit('6.9.3','PASS','root-auth',[n for n,_ in roots],detail='No configured root SSH key')
        users=groups('system login user'); classes=groups('system login class')
        if users and not any(t and t[0]=='authentication' and len(t)>1 and t[1].startswith('ssh-') for h in users.values() for _,t in h):
            emit('6.6.13','PASS','login-inventory',[n for h in users.values() for n,_ in h])
        if classes:
            vals=[field(h,'idle-timeout') for h in classes.values()]
            if all(v and len(v)==1 and v[0].isdigit() and 1<=int(v[0])<=15 for v,_ in vals):
                emit('6.6.3','PASS','login-inventory',[n for _,ls in vals for n in ls])
        vals=[field(h,'class') for h in users.values()]
        if vals and all(v and len(v)==1 and v[0] in classes for v,_ in vals):
            emit('6.6.6','PASS','login-inventory',[n for _,ls in vals for n in ls])
        loops=hits('interfaces lo0')
        addresses=[(n,t) for n,t in loops if len(t)>=5 and t[0]=='unit' and t[2]=='family' and t[3] in ('inet','inet6') and t[4]=='address']
        if addresses and all(sum(t[3]==fam for _,t in addresses)<=1 for fam in ('inet','inet6')):
            emit('3.9','PASS','interfaces',[n for n,_ in addresses])
        ntp=groups('system ntp server')
        if ntp and not hits('system ntp peer'):
            vals=[field(h,'version') for h in ntp.values()]
            if all(v==['4'] for v,_ in vals):
                emit('6.7.4','PASS','ntp',[n for _,ls in vals for n in ls])
        if not hits('snmp community'):
            for i in ('5.1','5.2','5.3'):emit(i,'NA','snmp',detail='No SNMPv1/v2 community configured')
        snmp=hits('snmp')
        if snmp and not any(t and any(x in ('read-write','write-view') for x in t) for _,t in snmp):
            emit('5.5','PASS','snmp',[n for n,_ in snmp],detail='No configured read-write or write-view')
        snmp_users=groups('snmp v3 usm local-engine user')
        remote=hits('snmp v3 usm remote-engine')
        for i,algo,start in [('5.6','privacy-aes128','privacy-'),('5.7','authentication-sha','authentication-')]:
            if not snmp_users and not remote:emit(i,'NA','snmp',detail='No SNMPv3 USM user configured')
            elif snmp_users and not remote and all({t[0] for _,t in h if t and t[0].startswith(start)}=={algo} for h in snmp_users.values()):
                emit(i,'PASS','snmp',[n for h in snmp_users.values() for n,t in h if t and t[0]==algo],detail='All local USM users have source-candidate algorithm; no assertion of key validity')
    else:
        rec,issues,version=parse_f(text)
        if issues or version!='7.4.3' or not re.search(r'^#config-version=FGT60F-7\.4\.3-[^\n]*:vdom=0\s*$',text,re.M):
            return ir,d,rows
        # Reject any context override, unset, duplicate fields or duplicate objects.
        if any(op!='set' or any(k=='config' and v in ('vdom','global') for k,v in p) for _,p,op,_,_ in rec):
            return ir,d,rows
        blocks={}; stack=[]; seen=set()
        for n,line in enumerate(text.splitlines(),1):
            if not line.strip() or line.lstrip().startswith('#'):continue
            t=tok(line.strip()); k=t[0]
            if k=='config':stack.append(('config',' '.join(t[1:])))
            elif k=='edit':stack.append(('edit',t[1]))
            elif k in ('next','end'):stack.pop();continue
            else:continue
            p=tuple(stack)
            if p in seen:return ir,d,rows
            seen.add(p)
            if len(p)==1:blocks[p[0][1]]={}
            if len(p)==2 and p[1][0]=='edit':blocks[p[0][1]][p[1][1]]={}
        fields={}
        for n,p,op,k,v in rec:
            if (p,k) in fields:return ir,d,rows
            fields[p,k]=(v,n)
        def value(block,key,obj=None):
            p=(('config',block),)+((('edit',obj),) if obj is not None else ())
            return fields.get((p,key),(None,None))
        def objnames(b):return blocks.get(b,{})
        zones=objnames('system zone')
        if not zones:emit('1.2','NA','zones',detail='No zones configured')
        else:
            vals=[value('system zone','intrazone',z) for z in zones]
            if all(v in (None,['deny']) for v,_ in vals):
                emit('1.2','PASS','zones',[n for _,n in vals if n],['f-zone'] if any(v is None for v,_ in vals) else [],detail='Every enumerated zone denies intra-zone by setting or documented default')
        admins=objnames('system admin')
        if admins and 'admin' not in admins and any(value('system admin','accprofile',a)[0]==['super_admin'] for a in admins):
            emit('2.4.1','PASS','admins',[n for a in admins for _,n in [value('system admin','accprofile',a)] if n],detail='Renamed administrator present; default admin absent')
        # Only source criterion trusthost1; no promotion from partial IPv4/IPv6 restrictions.
        ifaces=objnames('system interface')
        if ifaces:
            vals=[value('system interface','allowaccess',a) for a in ifaces]
            # This is the source's IPv4 allowaccess criterion, not proof IPv6 is secured.
            ipv6=[value('system interface','ip6-allowaccess',a) for a in ifaces]
            # IPv6 allowaccess can also occur in the nested config ipv6 block.
            nested_bad=any(k=='ip6-allowaccess' and {'http','telnet'}&set(v) for _,p,_,k,v in rec if p and p[0]==('config','system interface'))
            if all(v and not {'http','telnet'}&set(v) for v,_ in vals) and not nested_bad and not any(v and {'http','telnet'}&set(v) for v,_ in ipv6):
                emit('2.4.5','PASS','interfaces',[n for _,n in vals],detail='All enumerated IPv4 allowaccess values exclude HTTP/Telnet; IPv6 and runtime not assessed')
        snmp=objnames('system snmp user')
        if 'system snmp community' in blocks and not objnames('system snmp community') and snmp and any(value('system snmp user','status',u)[0]!=['disable'] for u in snmp) and value('system snmp sysinfo','status')[0]==['enable']:
            # Source's static criterion, not proof that user credentials or operational SNMP work.
            emit('2.3.1','PASS','snmp',[value('system snmp sysinfo','status')[1]],detail='Agent enabled, explicitly empty community block, v3 user present')
        v,n=value('system password-policy','status')
        if v is None:emit('2.2.1','FAIL','password-policy',defaults=['f-password'],detail='Password policy disabled by documented default')
        # Fail only on accept policies: avoid assuming deny-policy-specific defaults.
        for p in objnames('firewall policy'):
            if value('firewall policy','action',p)[0]==['accept'] and value('firewall policy','logtraffic',p)[0] is None:
                emit('3.4','FAIL','firewall-policies',[value('firewall policy','action',p)[1]],['f-logtraffic'],detail='Accept policy lacks all-session logging by documented default')
        ef=DEFAULTS['f-eventfilter']['fields']
        vals=[value('log eventfilter',k) for k in ef]
        extra=[k for (p,k) in fields if p==(('config','log eventfilter'),) and k not in ef]
        if not extra and all(v in (None,['enable']) for v,_ in vals):
            emit('7.1.1','PASS','eventfilter',[n for _,n in vals if n],['f-eventfilter'] if any(v is None for v,_ in vals) else [], detail='All documented eventfilter flags enabled; not evidence of delivery or retention')
        dns=objnames('dnsfilter profile')
        if dns:
            vals=[value('dnsfilter profile','log-all-domain',a) for a in dns]
            if all(v==['enable'] for v,_ in vals):
                emit('4.3.2','PASS','dnsfilter',[n for _,n in vals],detail='All enumerated DNS filter profiles configure log-all-domain; application to policy not assessed')
    return ir,d,rows

def main():
    p=argparse.ArgumentParser();p.add_argument('--out',type=Path,required=True);a=p.parse_args()
    a.out.mkdir(parents=True,exist_ok=True)
    profiles=json.loads((ROOT/'lab_profiles_cd.json').read_text())
    summary={};changes=[];remaining=[]
    def write(path,data):path.write_text(json.dumps(data,indent=2,ensure_ascii=False)+'\n')
    for cfg in sorted((ROOT/'samples').glob('*/*.txt')):
        t=cfg.read_text(encoding='utf-8-sig');profile=profiles[cfg.stem]
        ir,d,s=evaluate(t);_,_,b=ab(t,profile['ab']);ir2,d2,l=evaluate(t,profile)
        assert (ir,d)==(ir2,d2)
        assert (ir,d,s)==ab(t)
        assert [r['id'] for r in b]==[r['id'] for r in l]
        o=a.out/cfg.stem;o.mkdir(exist_ok=True)
        for name,x in [('strict',s),('lab_ab',b),('lab_cd',l),('normalized',ir),('diagnostics',d)]:write(o/(name+'.json'),x)
        summary[cfg.stem]={k:dict(Counter(r['verdict'] for r in v)) for k,v in [('strict',s),('lab_ab',b),('lab_cd',l)]}
        for r,q in zip(b,l):
            if r!=q:
                assert r['verdict']=='UNKNOWN' and q['verdict'] in ('PASS','FAIL','NA')
                changes.append(dict(sample=cfg.stem,id=q['id'],title=q['title'],before=r['verdict'],after=q['verdict'],reason=q['reason'],scope=q['evidence_scope'],defaults=';'.join(x['path'] for x in q['evidence_defaults']),detail=q.get('evidence_detail','')))
            if q['verdict']=='UNKNOWN':remaining.append(dict(sample=cfg.stem,id=q['id'],title=q['title'],reason=q['reason']))
    for name,data,cols in [('transitions',changes,['sample','id','title','before','after','reason','scope','defaults','detail']),('remaining_unknown',remaining,['sample','id','title','reason'])]:
        with (a.out/(name+'.csv')).open('w',newline='',encoding='utf-8') as f:
            w=csv.DictWriter(f,fieldnames=cols);w.writeheader();w.writerows(data)
    write(a.out/'summary.json',summary);print(json.dumps(summary,indent=2))
if __name__=='__main__':main()
