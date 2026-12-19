"""MV06B: Juniper scoped static qualification, exact synthetic fixture hash."""
import argparse,csv,json,re,ipaddress
from collections import Counter,defaultdict
from pathlib import Path
from mv06a import evaluate as a
from mv05cd import evaluate as cd,digest,J
from mv03 import parse_j
ROOT=Path(__file__).resolve().parent
SCOPES={'routing','interfaces','snmp','services','oob','login','system','aaa','ntp','syslog','archive'}
DOC='https://www.juniper.net/documentation/us/en/software/junos/'
PROXY=DOC+'multicast-l2/topics/task/interfaces-configuring-restricted-unrestricted-proxy-arp.html'
ECHO=DOC+'cli-reference/topics/ref/statement/no-multicast-echo-edit-system.html'
SSH=DOC+'cli-reference/topics/ref/statement/system-edit-ssh-hostkey-algorithm-list.html'
NTP=DOC+'time-mgmt/topics/concept/ntp-authentication-keys.html'
def evaluate(text,cd_profile=None,profile=None,fortinet_profile=None):
    ir,d,rows=a(text,cd_profile,fortinet_profile)
    if profile is None:return ir,d,rows
    if (d['vendor']!='juniper' or profile.get('mode')!='LAB_MV06B' or profile.get('basis')!='synthetic_fixture_inventory' or profile.get('sha256')!=digest(text)
        or not isinstance(profile.get('scopes'),list) or any(x not in SCOPES for x in profile['scopes']) or not isinstance(profile.get('oob_interfaces'),list) or not all(isinstance(x,str) for x in profile['oob_interfaces'])):raise ValueError('Invalid MV06B profile')
    rec,issues=parse_j(text)
    if not d['audit_candidate_scope_ok'] or issues or any(l.lstrip().startswith('deactivate ') for l in text.splitlines()) or any(t[0] in ('groups','routing-instances','logical-systems') or any(x in ('apply-groups','apply-groups-except','interface-range') for x in t) for _,t in rec):return ir,d,rows
    def h(p):
        p=p.split();return [(n,t[len(p):]) for n,t in rec if t[:len(p)]==p]
    if [t for n,t in h('version')]!=[['23.2R1.13']]:return ir,d,rows
    scopes=set(profile['scopes']);by={r['id']:r for r in rows}
    def emit(i,v,scope,ls,detail,source=None,default=False):
        r=by[J+i]
        if scope not in scopes or r['verdict']!='UNKNOWN':return
        r.update(previous_verdict='UNKNOWN',previous_reason=r['reason'],verdict=v,
                 reason='LAB_MV06B_DOCUMENTED_DEFAULT' if default else 'LAB_MV06B_SCOPED_STATIC_EVIDENCE',
                 lines=sorted(set(ls)),evidence_scope=scope,evidence_sha256=digest(text),qualification='LAB_SOURCE_CANDIDATE_ONLY',evaluation_layer='MV06B',evidence_detail=detail)
        if source:r['evidence_source']=source
    def lines(hits):return [n for n,t in hits]
    def exact(p):
        hits=h(p);return len(hits)==1 and hits[0][1]==[]
    def group(p):
        g=defaultdict(list)
        for n,t in h(p):
            if t:g[t[0]].append((n,t[1:]))
        return g
    def field(hits,k):
        out=[(n,t[1:]) for n,t in hits if t and t[0]==k]
        return (out[0][1] if len(out)==1 else None),lines(out)
    def flat(hits):
        v=[]
        for n,t in hits:
            if len(t)>2 and t[0]=='[' and t[-1]==']':t=t[1:-1]
            if not t or any(x in ('[',']') for x in t):return []
            v+=t
        return v
    def ip(x):
        try:return str(ipaddress.ip_address(x))
        except ValueError:return None
    # Applicability, not runtime absence. Cross-scope closure needed for dial/BFD/VRRP.
    if {'interfaces','routing'}<=scopes:
        if not any(re.fullmatch(r'dl\d+',x) for x in group('interfaces')) and not any('dialer' in t or 'incoming-map' in t for _,t in rec):
            for i in ('3.1.1','3.1.2'):emit(i,'NA','interfaces',[],'No dialer in attested synthetic inventory')
            emit('3.1.3','PASS','interfaces',[],'No dial-in interface or incoming map configured')
        for token,ids in [('vrrp-group',('3.2.1','3.2.2')),('bfd-liveness-detection',('4.6.1','4.6.2'))]:
            if not any(token in t or (token=='vrrp-group' and 'vrrp' in t) or (token=='bfd-liveness-detection' and 'bfd' in t) for _,t in rec):
                for i in ids:emit(i,'NA','routing',[],f'{token} not configured in closed synthetic routing/interface inventory')
    if not h('protocols bgp'):emit('4.1.3','NA','routing',[],'No configured BGP; active eBGP GTSM still unqualified')
    if not any('proxy-arp' in t for _,t in rec):emit('3.5','PASS','interfaces',[],'Interface proxy ARP omitted; disabled by documented default',PROXY,True)
    if exact('protocols router-discovery disable'):emit('4.10.1','PASS','routing',lines(h('protocols router-discovery disable')),'Explicit disabled statement')
    # SNMP client-lists and binding of every explicitly configured listener.
    if not h('snmp community') and not h('snmp client-list'):emit('5.4','NA','snmp',[],'No community or client-list configured')
    addrs={}
    for n,t in h('interfaces'):
        if len(t)>=7 and t[1]=='unit' and t[3]=='family' and t[4] in ('inet','inet6') and t[5]=='address':
            try:addrs.setdefault(t[0]+'.'+t[2],[]).append((str(ipaddress.ip_interface(t[6]).ip),n))
            except ValueError:pass
    def binding(hits,i,j,scope):
        v=flat(hits)
        if not v or 'interfaces' not in scopes or not all(x in addrs for x in v):return
        ls=lines(hits)+[n for x in v for _,n in addrs[x]]
        emit(i,'PASS',scope,ls,'All configured bindings resolve to declared addressed logical interfaces')
        if 'oob' in scopes and set(v)<=set(profile['oob_interfaces']):emit(j,'PASS',scope,ls,'Bindings match synthetic OOB inventory; no physical isolation proof')
    if h('snmp'):binding(h('snmp interface'),'5.8','5.9','snmp')
    listeners=[p for p in ('http','https') if h('system services web-management '+p)]
    if listeners and all(h('system services web-management '+p+' interface') for p in listeners):
        binding(sum((h('system services web-management '+p+' interface') for p in listeners),[]),'6.10.2.6','6.10.2.7','services')
    hk=h('system services ssh hostkey-algorithm-list');v=flat(hk)
    if v and not h('system services ssh hostkey-algorithm') and set(v)<={'ecdsa-sha2-nistp256','ecdsa-sha2-nistp384','ecdsa-sha2-nistp521'}:
        for i in ('6.10.1.11','6.10.1.12'):emit(i,'PASS','services',lines(hk),'Explicit ECDSA-only host-key list for release 22.3+',SSH)
    # Only explicit presence of system-wide no-public-keys; not a recommendation to deploy.
    if exact('system services ssh no-public-keys'):emit('6.10.1.13','PASS','services',lines(h('system services ssh no-public-keys')),'System-wide public-key authentication explicitly disabled; legacy source criterion only')
    if h('system services ssh') and not h('system services ssh no-public-keys') and any(t and 'authentication' in t and any(x.startswith('ssh-') for x in t) for _,t in h('system login user')):
        emit('6.10.1.13','FAIL','services',lines(h('system login user')),'SSH user key configured without system-wide public-key disable')
    syslogs=[(n,t) for n,t in h('system syslog host') if len(t)==3 and ip(t[0]) and t[1]=='any' and t[2] in ('any','info')]
    if not any(t and not ip(t[0]) for _,t in h('system syslog host')):
        count=len({ip(t[0]) for n,t in syslogs})
        for i,m in [('6.12.1',1),('6.12.2',2)]:emit(i,'PASS' if count>=m else 'FAIL','syslog',lines(syslogs),f'{count} distinct configured IP syslog hosts with any/info; required {m}; no delivery proof')
    if exact('system no-multicast-echo'):emit('6.15','PASS','system',lines(h('system no-multicast-echo')),'Explicit multicast echo disable',ECHO)
    elif not h('system no-multicast-echo'):emit('6.15','FAIL','system',[],'Omitted statement: documented default responds',ECHO,True)
    hn=h('system host-name')
    if len(hn)==1 and len(hn[0][1])==1 and re.search(r'(?i)(?:^|[-_.])(?:juniper|vsrx|srx|mx|ex|qfx|acx|nfx|ptx)(?:[-_.]|\d|$)',hn[0][1][0]):emit('6.19','FAIL','system',lines(hn),'Hostname contains identifiable vendor/model token; source candidate criterion only')
    if exact('system default-address-selection'):emit('6.20','PASS','system',lines(h('system default-address-selection')),'Explicit default address selection')
    aaa={ (p,k):v for p in ('radius-server','tacplus-server') for k,v in group('system '+p).items()}
    order=flat(h('system authentication-order'))
    external=bool(aaa) or bool(set(order)&{'radius','tacplus'})
    if not external:
        for i in ('6.1.4','6.6.7','6.8.2','6.8.5'):emit(i,'NA','aaa',[],'External AAA not configured in synthetic inventory')
    else:
        events=flat(h('system accounting events'))
        if 'interactive-commands' in events:emit('6.1.4','PASS','aaa',lines(h('system accounting events')),'Interactive-command accounting configured')
        elif not h('system accounting events') or events:emit('6.1.4','FAIL','aaa',lines(h('system accounting events')),'Interactive-command accounting absent')
        sources=[field(g,'source-address') for g in aaa.values()]
        if sources and 'interfaces' in scopes and all(v and len(v)==1 and ip(v[0]) in {x for a in addrs.values() for x,n in a} for v,ls in sources):
            emit('6.8.5','PASS','aaa',[n for v,ls in sources for n in ls]+[n for a in addrs.values() for x,n in a],'Every enumerated AAA source matches a declared interface address')
    if not h('system radius-server') and 'radius' not in order:emit('6.8.4','NA','aaa',[],'RADIUS not configured')
    classes=group('system login class')
    if classes and all(field(g,'deny-commands')[0]==['start shell'] and not any(t and t[0] in ('allow-commands','allow-commands-regexps','deny-commands-regexps') for n,t in g) for g in classes.values()):
        emit('6.6.5','PASS','login',[n for g in classes.values() for n,t in g if t and t[0]=='deny-commands'],'All custom classes explicitly deny start shell, no alternate command regex; static source criterion only')
    sites=h('system archival configuration archive-sites')
    if exact('system archival configuration transfer-on-commit'):emit('6.2.1','PASS','archive',lines(h('system archival configuration transfer-on-commit')),'Explicit transfer on commit')
    elif not h('system archival configuration transfer-on-commit'):emit('6.2.1','FAIL','archive',[],'No transfer-on-commit in closed inventory')
    if not sites:emit('6.2.2','FAIL','archive',[],'No SCP archive site configured')
    elif all(t and t[0].startswith(('scp://','ftp://','file://','http://','tftp://','sftp://','pasvftp://')) for n,t in sites):
        emit('6.2.2','PASS' if any(t[0].startswith('scp://') for n,t in sites) else 'FAIL','archive',lines(sites),'SCP archive destination presence criterion')
        if all(t[0].startswith('scp://') for n,t in sites):emit('6.2.3','PASS','archive',lines(sites),'All configured archive sites use SCP; no transfer proof')
    servers=group('system ntp server')
    if servers and all(ip(x) for x in servers) and not h('system ntp peer'):
        emit('6.7.2','PASS' if len({ip(x) for x in servers})>=3 else 'FAIL','ntp',lines(h('system ntp server')),'Distinct configured NTP server IP count; no reachability proof')
        boot=h('system ntp boot-server')
        if not boot:emit('6.7.3','FAIL','ntp',[],'No boot-server configured')
        elif len(boot)==1 and len(boot[0][1])==1 and ip(boot[0][1][0]):emit('6.7.3','PASS','ntp',lines(boot),'Explicit boot-server IP')
        keys=group('system ntp authentication-key'); trusted=set(flat(h('system ntp trusted-key')))
        checks=[];types=[];ls=lines(h('system ntp trusted-key'))
        for g in servers.values():
            ref,rl=field(g,'key');ls+=rl
            if ref is None:
                checks.append('UNKNOWN' if rl else 'FAIL');continue
            if len(ref)!=1 or not ref[0].isdigit() or not 0<int(ref[0])<=4294967295:checks.append('UNKNOWN');continue
            k=ref[0]
            if k not in keys or k not in trusted:checks.append('FAIL');continue
            # Junos display set syntax: type sha256 value <redacted>.
            keydef=[(n,t) for n,t in keys[k] if len(t)==4 and t[0]=='type' and t[2]=='value' and t[1] in ('md5','sha1','sha256') and t[3]]
            if len(keydef)!=1 or len(keys[k])!=1:checks.append('UNKNOWN');continue
            ls+=lines(keydef);types.append(keydef[0][1][1]);checks.append('PASS')
        if 'FAIL' in checks:emit('6.7.5','FAIL','ntp',ls,'At least one server lacks a configured trusted key reference',NTP)
        elif checks and all(x=='PASS' for x in checks):
            emit('6.7.5','PASS','ntp',ls,'Every server references a configured trusted key; redacted value is not cryptographically validated',NTP)
            emit('6.7.7','PASS' if set(types)=={'sha256'} else 'FAIL','ntp',ls,'Configured key algorithms only; SHA256 criterion, not authentication success',NTP)
    return ir,d,rows

def run(out):
    out.mkdir(parents=True,exist_ok=True)
    old=json.loads((ROOT/'lab_profiles_cd.json').read_text());new=json.loads((ROOT/'profiles_mv06b.json').read_text())
    summary=json.loads((ROOT/'results_mv06a/summary.json').read_text());trans=[];rem=[]
    def tally(rows):return dict(Counter(r['verdict'] for r in rows))
    def write(p,obj):p.write_text(json.dumps(obj,indent=2,ensure_ascii=False)+'\n')
    for cfg in sorted((ROOT/'samples/juniper-junos').glob('*.txt')):
        name=cfg.stem;t=cfg.read_text();p=new[name];e=(ROOT/'samples_mv06b'/cfg.name).read_text()
        strict=cd(t);base=cd(t,old[name]);same=evaluate(t,old[name],p['original']);ec=cd(e,p['enriched']['cd']);en=evaluate(e,p['enriched']['cd'],p['enriched']['mv06b'])
        assert strict==evaluate(t) and same[:2]==base[:2] and en[:2]==ec[:2]
        dest=out/name;dest.mkdir(exist_ok=True)
        for key,obj in [('strict',strict[2]),('lab_cd',base[2]),('same',same[2]),('enriched_cd',ec[2]),('enriched',en[2]),('enriched_normalized',en[0]),('enriched_diagnostics',en[1])]:write(dest/(key+'.json'),obj)
        summary[name].update(mv06b_same=tally(same[2]),enriched_cd=tally(ec[2]),mv06b_enriched=tally(en[2]))
        for x,y,z,w in zip(base[2],same[2],ec[2],en[2]):
            assert x['id']==y['id']==z['id']==w['id']
            if x['verdict']!='UNKNOWN':assert x==y,x['id']
            if z['verdict']!='UNKNOWN':assert z==w,z['id']
            for label,u,v in [('same_input_engine',x,y),('enriched_evidence_cd',x,z),('enriched_engine',z,w),('original_to_enriched_final',y,w)]:
                if u['verdict']!=v['verdict']:trans.append(dict(sample=name,comparison=label,id=u['id'],title=u['title'],before=u['verdict'],after=v['verdict'],reason=v['reason'],detail=v.get('evidence_detail','')))
            if w['verdict']=='UNKNOWN':rem.append(dict(sample=name,id=w['id'],title=w['title'],reason=w['reason']))
    write(out/'summary.json',summary)
    for fn,items,keys in [('transitions',trans,['sample','comparison','id','title','before','after','reason','detail']),('remaining_unknown',rem,['sample','id','title','reason'])]:
        with (out/(fn+'.csv')).open('w',newline='',encoding='utf8') as f:
            w=csv.DictWriter(f,fieldnames=keys);w.writeheader();w.writerows(items)
    print(json.dumps(summary,indent=2))
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--out',type=Path,required=True);run(p.parse_args().out)
