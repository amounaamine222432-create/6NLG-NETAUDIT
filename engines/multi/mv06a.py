"""Fortinet qualification layer: explicit inventory, guarded LAB only.
No modification to historical STRICT, Juniper, or the normalized contract."""
import argparse,csv,hashlib,ipaddress,json,re
from collections import Counter,defaultdict
from pathlib import Path
from mv03 import parse_f,tok
from mv05cd import evaluate as cd, digest, F
ROOT=Path(__file__).resolve().parent
SCOPES={'hostname','admins','snmp','policy','log-settings','profiles','vpn'}
SOURCE_LOG='https://docs.fortinet.com/document/fortigate/7.4.3/cli-reference/196223761/config-log-setting'
BUILTIN={'DNS','HTTP','HTTPS','SSH','PING','NTP'}

def inventory(text):
    """Read every object, including empty edits; reject ambiguous CLI."""
    rec,issues,version=parse_f(text)
    headers=[x for x in text.splitlines() if x.startswith('#config-version=')]
    if issues or version!='7.4.3' or len(headers)!=1 or not re.fullmatch(r'#config-version=FGT60F-7\.4\.3-[^\n]*:vdom=0',headers[0]):return None
    blocks=defaultdict(set);fields={};seen=set();stack=[]
    for n,line in enumerate(text.splitlines(),1):
        if not line.strip() or line.lstrip().startswith('#'):continue
        t=tok(line.strip());k=t[0]
        if k=='config':
            name=' '.join(t[1:])
            if name in ('global','vdom'):return None
            stack.append(('config',name))
        elif k=='edit':stack.append(('edit',t[1]))
        elif k in ('next','end'):stack.pop();continue
        elif k=='set':continue
        else:return None
        p=tuple(stack)
        if p in seen:return None
        seen.add(p)
        if len(p)==1:blocks[p[0][1]]
        if len(p)==2 and p[1][0]=='edit':blocks[p[0][1]].add(p[1][1])
    for n,p,op,k,v in rec:
        if op!='set' or (p,k) in fields:return None
        fields[p,k]=(tuple(v),n)
    return blocks,fields

def evaluate(text,cd_profile=None,profile=None):
    ir,d,rows=cd(text,cd_profile)
    if profile is None:return ir,d,rows
    if (d['vendor']!='fortinet' or profile.get('mode')!='LAB_MV06A' or profile.get('basis')!='synthetic_fixture_inventory'
        or profile.get('sha256')!=digest(text) or not isinstance(profile.get('scopes'),list)
        or any(x not in SCOPES for x in profile['scopes'])):raise ValueError('Invalid MV06A profile')
    if not d['audit_candidate_scope_ok']:return ir,d,rows
    inv=inventory(text)
    if inv is None:return ir,d,rows
    blocks,fields=inv;scopes=set(profile['scopes']);by={r['id']:r for r in rows}
    def val(b,k,obj=None):
        p=(('config',b),)+((('edit',obj),) if obj is not None else ())
        return fields.get((p,k),(None,None))
    def names(b):return sorted(blocks.get(b,()))
    def emit(i,v,scope,ls,detail,source=None):
        r=by[F+i]
        if r['verdict']!='UNKNOWN' or scope not in scopes:return
        r.update(previous_verdict='UNKNOWN',previous_reason=r['reason'],verdict=v,
                 reason='LAB_MV06A_DOCUMENTED_DEFAULT' if source else 'LAB_MV06A_EXPLICIT_SCOPED_EVIDENCE',
                 lines=sorted(set(n for n in ls if n)),evidence_scope=scope,evidence_sha256=digest(text),
                 qualification='LAB_SOURCE_CANDIDATE_ONLY',evaluation_layer='MV06A',evidence_detail=detail)
        if source:r['evidence_source']=source
    # Source criterion only: an explicit non-factory name, no assertion of organization policy.
    h,n=val('system global','hostname')
    if h and len(h)==1 and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,62}',h[0]) and not re.match(r'(?i)^(fortigate|fg[tv]?[0-9])',h[0]) and not re.fullmatch(r'FG[A-Z0-9]{2,6}[A-Z]{2}\d{6,}',h[0],re.I):
        emit('2.1.5','PASS','hostname',[n],'Configured hostname does not match factory candidate patterns')
    def restricted(v):
        try:return v is not None and len(v)==2 and ipaddress.IPv4Network((v[0],v[1]),strict=False).prefixlen>0 and not (ipaddress.IPv4Address(v[0]).is_unspecified or ipaddress.IPv4Address(v[0]).is_multicast)
        except (ValueError,TypeError):return False
    admins=names('system admin')
    # Exactly the source's trusthost1 test, not effective IPv6/SSO/admin API access.
    if admins:
        x=[val('system admin','trusthost1',u) for u in admins]
        if all(restricted(v) for v,n in x):
            emit('2.4.2','PASS','admins',[n for v,n in x],'All enumerated system admin accounts have a specific IPv4 trusthost1; no runtime or IPv6 proof')
    users=names('system snmp user')
    def host_list(v):
        try:return bool(v) and all(not (ipaddress.ip_address(x).is_unspecified or ipaddress.ip_address(x).is_multicast) for x in v)
        except ValueError:return False
    if users:
        host=[val('system snmp user','notify-hosts',u) for u in users]
        q=[val('system snmp user','queries',u) for u in users]
        if all(host_list(v) for v,n in host) and all(v is None or host_list(v) for v,n in [val('system snmp user','notify-hosts6',u) for u in users]):
            emit('2.3.2','PASS','snmp',[n for v,n in host],'Every enumerated SNMPv3 user has concrete notification hosts; source criterion only, not GET access proof')
        if all(v==('disable',) for v,n in q):
            emit('2.3.3','PASS','snmp',[n for v,n in q],'Every enumerated SNMPv3 user explicitly disables queries')
    # All policy objects must have explicit actions and statuses for a universal PASS.
    policies=names('firewall policy')
    # Unsupported alternate policy families preclude closure.
    alt=any(b.startswith('firewall ') and b in ('firewall policy6','firewall proxy-policy','firewall security-policy','firewall multicast-policy','firewall multicast-policy6') and blocks[b] for b in blocks)
    accept=[];valid=bool(policies) and not alt
    for p in policies:
        action,an=val('firewall policy','action',p);st,sn=val('firewall policy','status',p)
        if action not in [('accept',),('deny',)] or st not in [('enable',),('disable',)]:valid=False
        if action==('accept',) and st==('enable',):accept.append(p)
    if valid and accept:
        services=[val('firewall policy','service',p) for p in accept]
        # Restrict positive proof to a known narrow service set, no custom groups/negation.
        if all(v and set(v)<=BUILTIN and not set(v)&(set(names('firewall service custom'))|set(names('firewall service group'))) for v,n in services) and all(val('firewall policy','service-negate',p)[0] in (None,('disable',)) and val('firewall policy','internet-service',p)[0] in (None,('disable',)) for p in accept):
            emit('3.2','PASS','policy',[n for v,n in services],'Every active accept rule uses only enumerated built-in services; explicit action/status; no ALL or custom groups')
    # Implicit deny logging is required by source description. Documented 7.4.3 default
    # is disable, but apply omission solely to an attested synthetic log-settings scope.
    logs=[val('log setting',k) for k in ('fwpolicy-implicit-log','fwpolicy6-implicit-log')]
    if any(v==('disable',) for v,n in logs):
        emit('3.4','FAIL','log-settings',[n for v,n in logs],'At least one implicit policy logging flag is disabled')
    elif any(v is None for v,n in logs):
        emit('3.4','FAIL','log-settings',[],'At least one implicit policy logging flag omitted; documented default disable',SOURCE_LOG)
    elif valid and 'policy' in scopes and all(v==('enable',) for v,n in logs):
        vals=[val('firewall policy','logtraffic',p) for p in policies]
        if all(v==('all',) for v,n in vals):
            emit('3.4','PASS','log-settings',[n for v,n in logs+vals],'All enumerated policies and both implicit-deny flags log all sessions; not delivery evidence')
    # Resolve profile names to objects and require explicit settings on every active
    # accept policy. WAN and DNS applicability are conservative.
    if valid and accept and 'policy' in scopes:
        for i,b,ref,key,good in [('4.1.1','ips sensor','ips-sensor','scan-botnet-connections','block'),('4.3.1','dnsfilter profile','dnsfilter-profile','block-botnet','enable'),('4.3.3','dnsfilter profile','dnsfilter-profile',None,None),('4.5.2','application list','application-list','enforce-default-app-port','enable')]:
            checks=[];ls=[];unknown=False
            for p in accept:
                dst,dn=val('firewall policy','dstintf',p)
                if not dst:unknown=True;continue
                roles=[val('system interface','role',x) for x in dst]
                if not all(v in (('wan',),('lan',),('dmz',)) for v,n in roles):unknown=True;continue
                if i!='4.5.2' and all(v!=('wan',) for v,n in roles):continue
                if i!='4.5.2' and not all(v==('wan',) for v,n in roles):unknown=True;continue
                if i=='4.3.1':
                    svc,z=val('firewall policy','service',p)
                    if not svc or not ('DNS' in svc or 'ALL' in svc):unknown=True;continue
                utm,un=val('firewall policy','utm-status',p);refname,rn=val('firewall policy',ref,p)
                ls.extend([dn,un,rn]+[n for v,n in roles])
                if utm==('disable',):checks.append('FAIL' if i!='4.5.2' else 'UNKNOWN');continue
                if val('firewall policy','profile-type',p)[0] not in (None,('single',)) or utm!=('enable',) or not refname or len(refname)!=1 or refname[0] not in names(b):checks.append('UNKNOWN');continue
                if key:
                    v,n=val(b,key,refname[0]);ls.append(n)
                    checks.append('PASS' if v==(good,) else 'FAIL' if v==('disable',) else 'UNKNOWN')
                else:checks.append('PASS')
            if 'FAIL' in checks:emit(i,'FAIL','profiles',ls,'Explicit failing policy/profile relationship')
            elif checks and not unknown and all(x=='PASS' for x in checks):emit(i,'PASS','profiles',ls,'Every applicable enumerated active accept policy explicitly enables UTM and references matching profile; static only')
    # SSL VPN explicitly disabled: these SSL portal requirements are conditional.
    st,n=val('vpn ssl settings','status')
    if st==('disable',):
        for i in ('6.1.1','6.1.2'):emit(i,'NA','vpn',[n],'SSL VPN explicitly disabled in synthetic scope; not a claim about other VPN types')
    return ir,d,rows

def run(out):
    out.mkdir(parents=True,exist_ok=True)
    profiles=json.loads((ROOT/'lab_profiles_cd.json').read_text())
    new=json.loads((ROOT/'profiles_mv06a.json').read_text())
    summary={};transitions=[];remaining=[]
    def write(p,obj):p.write_text(json.dumps(obj,indent=2,ensure_ascii=False)+'\n')
    def tally(rows):return dict(Counter(r['verdict'] for r in rows))
    for cfg in sorted((ROOT/'samples').glob('*/*.txt')):
        t=cfg.read_text(encoding='utf-8-sig');name=cfg.stem
        base=cd(t,profiles[name]);strict=cd(t)
        assert strict==evaluate(t)
        dest=out/name;dest.mkdir(exist_ok=True)
        write(dest/'strict.json',strict[2]);write(dest/'lab_cd.json',base[2])
        if name.startswith('juniper'):
            assert evaluate(t,profiles[name])==base
            summary[name]={'strict':tally(strict[2]),'lab_cd':tally(base[2]),'mv06a_same':tally(base[2])}
            continue
        same=evaluate(t,profiles[name],new[name]['original'])
        enriched=(ROOT/'samples_mv06a'/cfg.name).read_text()
        ep=new[name]['enriched'];ec=cd(enriched,ep['cd']);en=evaluate(enriched,ep['cd'],ep['mv06a'])
        assert same[:2]==base[:2] and en[:2]==ec[:2]
        for name2,r in [('same',same[2]),('enriched_cd',ec[2]),('enriched',en[2]),('enriched_normalized',en[0]),('enriched_diagnostics',en[1])]:write(dest/(name2+'.json'),r)
        summary[name]={'strict':tally(strict[2]),'lab_cd':tally(base[2]),'mv06a_same':tally(same[2]),'enriched_cd':tally(ec[2]),'mv06a_enriched':tally(en[2])}
        for a,b,c,e in zip(base[2],same[2],ec[2],en[2]):
            assert a['id']==b['id']==c['id']==e['id']
            if a['verdict']!='UNKNOWN':assert a['verdict']==b['verdict']==e['verdict'],a['id']
            if c['verdict']!='UNKNOWN':assert c==e
            for label,x,y in [('same_input_engine',a,b),('enriched_evidence_cd',a,c),('enriched_engine',c,e)]:
                if x['verdict']!=y['verdict']:
                    transitions.append(dict(sample=name,comparison=label,id=x['id'],title=x['title'],before=x['verdict'],after=y['verdict'],reason=y['reason'],detail=y.get('evidence_detail','')))
            if e['verdict']=='UNKNOWN':remaining.append(dict(sample=name,id=e['id'],title=e['title'],reason=e['reason']))
    write(out/'summary.json',summary)
    for fn,items,keys in [('transitions',transitions,['sample','comparison','id','title','before','after','reason','detail']),('remaining_unknown',remaining,['sample','id','title','reason'])]:
        with (out/(fn+'.csv')).open('w',newline='',encoding='utf8') as f:
            w=csv.DictWriter(f,fieldnames=keys);w.writeheader();w.writerows(items)
    print(json.dumps(summary,indent=2))
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--out',type=Path,required=True);run(p.parse_args().out)
