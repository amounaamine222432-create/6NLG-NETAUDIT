"""MV06C additive static qualification of the remaining nominal candidates.
Synthetic LAB only: no equipment/license/secret assertion.
"""
import argparse,csv,json,copy,re
from pathlib import Path
from collections import Counter
from mv06b import evaluate as b
from mv06a import inventory
from mv03 import parse_j,tok
from mv05cd import digest,J,F
ROOT=Path(__file__).resolve().parent
JSC={'console','system','icmp','aaa'}
FSC={'av','automation'}
DOC='https://www.juniper.net/documentation/us/en/software/junos/'
CONSOLE=DOC+'junos-overview/topics/task/port-console-and-auxiliary-configuring.html'
AUTO=DOC+'cli-reference/topics/ref/statement/autoinstallation-edit-system.html'
ICMP=DOC+'transport-ip/topics/topic-map/icmp.html'
AAA=DOC+'user-access/topics/topic-map/junos-os-user-authentication-overview.html'
AV='https://docs.fortinet.com/document/fortigate/7.4.5/cli-reference/110338989/config-antivirus-profile'
STITCH='https://docs.fortinet.com/document/fortigate/7.4.8/administration-guide/881990'
PROTOS={'http','ftp','imap','pop3','smtp','mapi','nntp','cifs','ssh'}
def evaluate(text,cd_profile=None,profile_b=None,fortinet_profile=None,profile=None):
    ir,d,rows=b(text,cd_profile,profile_b,fortinet_profile)
    if profile is None:return ir,d,rows
    vendor=d['vendor'];scopes=profile.get('scopes')
    if (vendor not in ('juniper','fortinet') or profile.get('vendor')!=vendor or profile.get('mode')!='LAB_MV06C' or profile.get('basis')!='synthetic_fixture_inventory' or profile.get('sha256')!=digest(text) or not isinstance(scopes,list) or any(x not in (JSC if vendor=='juniper' else FSC) for x in scopes)):raise ValueError('Invalid MV06C profile')
    if not d['audit_candidate_scope_ok']:return ir,d,rows
    pref=J if vendor=='juniper' else F;by={r['id']:r for r in rows}
    def emit(i,v,scope,ls,detail,source,default=False):
        r=by[pref+i]
        if r['verdict']!='UNKNOWN' or scope not in scopes:return
        r.update(previous_verdict='UNKNOWN',previous_reason=r['reason'],verdict=v,
                 reason='LAB_MV06C_DOCUMENTED_DEFAULT' if default else 'LAB_MV06C_SCOPED_STATIC_EVIDENCE',
                 evidence_scope=scope,evidence_sha256=digest(text),evaluation_layer='MV06C',qualification='LAB_SOURCE_CANDIDATE_ONLY',
                 lines=sorted(set(n for n in ls if n)),evidence_detail=detail,evidence_source=source)
    if vendor=='juniper':
        rec,issues=parse_j(text)
        if issues or any(l.lstrip().startswith('deactivate ') for l in text.splitlines()) or any(t[0] in ('groups','routing-instances','logical-systems') or any(x in ('apply-groups','apply-groups-except','interface-range') for x in t) for n,t in rec):return ir,d,rows
        def h(s):
            p=s.split();return [(n,t[len(p):]) for n,t in rec if t[:len(p)]==p]
        def ls(hits):return [n for n,t in hits]
        if [t for n,t in h('version')]!=[['23.2R1.13']]:return ir,d,rows
        console=h('system ports console')
        # A declared console configuration is the synthetic applicability witness.
        if console and all(t and t[0] in ('disable','insecure','authentication-order','log-out-on-disconnect','type') for n,t in console):
            for i,k in [('6.11.3','disable'),('6.11.4','insecure')]:
                x=h('system ports console '+k)
                if len(x)==1 and x[0][1]==[]:emit(i,'PASS','console',ls(x),'Explicit configured console control; not a physical console test',CONSOLE)
                elif not x:emit(i,'FAIL','console',ls(console),'Console control absent; documented default does not enforce this restriction',CONSOLE,True)
        if not h('system autoinstallation'):
            emit('6.13','PASS','system',[],'No configured system autoinstallation statement in closed synthetic inventory; not a boot/USB/ZTP runtime test',AUTO)
        # Require both explicit singleton parameters in the documented modern syntax.
        # No default inference given platform-dependent support.
        for i,fam in [('6.5.1','4'),('6.5.2','6')]:
            path='system internet-options icmpv'+fam+'-rate-limit'
            x=h(path);vals={}
            for n,t in x:
                if len(t)!=2 or t[0] not in ('bucket-size','packet-rate') or t[0] in vals or not t[1].isdigit():break
                vals[t[0]]=int(t[1])
            else:
                if set(vals)=={'bucket-size','packet-rate'} and all(0<v<=4294967295 for v in vals.values()):
                    emit(i,'PASS','icmp',ls(x),'Both documented rate and bucket explicitly configured; no hardware effectiveness or threshold suitability claim',ICMP)
        # Local remote template only, not effective external authorization.
        aaa=h('system tacplus-server')+h('system radius-server')
        order=h('system authentication-order')
        if aaa and len(order)==1 and set(order[0][1])&{'tacplus','radius'}:
            remote=h('system login user remote');cls=h('system login user remote class')
            if len(cls)==1 and len(cls[0][1])==1:
                name=cls[0][1][0]
                if name not in {'super-user','read-only','operator','unauthorized'} and re.fullmatch(r'[A-Za-z0-9_-]+',name):
                    custom=h('system login class '+name+' permissions')
                    if custom and all(t for n,t in custom) and not h('system login user remote authentication'):
                        emit('6.6.7','PASS','aaa',ls(cls+custom+order),'Local remote template resolves to declared custom class; no AAA server-side authorization proof',AAA)
            elif not remote:emit('6.6.7','FAIL','aaa',ls(aaa+order),'External AAA configured but no remote user template in closed inventory',AAA)
    else:
        inv=inventory(text)
        if inv is None:return ir,d,rows
        blocks,fields=inv
        def path(b,obj=None):return (('config',b),)+((('edit',obj),) if obj is not None else ())
        def read(p,k):return fields.get((p,k),(None,None))
        def names(b):return sorted(blocks.get(b,()))
        # Every enumerated AV profile/protocol explicitly blocks outbreak traffic.
        profiles=names('antivirus profile')
        if profiles:
            observations=[];scans=[];lns=[]
            for name in profiles:
                for proto in sorted(PROTOS):
                    val,n=read(path('antivirus profile',name)+(('config',proto),),'outbreak-prevention')
                    scan,sn=read(path('antivirus profile',name)+(('config',proto),),'av-scan')
                    observations.append(val);scans.append(scan);lns.extend([n,sn])
            if any(v in (('disable',),('monitor',)) for v in observations):
                emit('4.2.3','FAIL','av',lns,'At least one explicitly disabled or monitor-only outbreak prevention flag',AV)
            elif all(v==('block',) for v in observations+scans):
                # Check all active accepts use a known attached AV profile, no profile groups.
                policies=names('firewall policy');ok=bool(policies);accepts=0
                if any(names(x) for x in ('firewall policy6','firewall proxy-policy','firewall security-policy')):ok=False
                for p in policies:
                    q=path('firewall policy',p);action,n=read(q,'action');status,m=read(q,'status')
                    if action not in (('accept',),('deny',)) or status not in (('enable',),('disable',)):ok=False
                    if action==('accept',) and status==('enable',):
                        accepts+=1
                        ref,rn=read(q,'av-profile');utm,un=read(q,'utm-status');pt,_=read(q,'profile-type')
                        lns.extend([rn,un])
                        if not ref or len(ref)!=1 or ref[0] not in profiles or utm!=('enable',) or pt not in (None,('single',)):ok=False
                if ok and accepts:emit('4.2.3','PASS','av',lns,'All enumerated profile protocol AV scanning and outbreak settings block and every active accept references one; license/database status not tested',AV)
        # Match actual trigger event and referenced action objects, not descriptions/names.
        q=path('system automation-stitch','Compromised Host Quarantine')
        status,n=read(q,'status');trigger,tn=read(q,'trigger')
        if status==('disable',):emit('5.1.1','FAIL','automation',[n],'Named compromised host stitch explicitly disabled',STITCH)
        if status==('enable',) and trigger and len(trigger)==1 and trigger[0] in names('system automation-trigger'):
            tp=path('system automation-trigger',trigger[0]);event,en=read(tp,'event-type');typ,ty=read(tp,'trigger-type')
            # Read every action edit (including empty ones) from original CLI.
            stack=[];edits=[]
            for l in text.splitlines():
                if not l.strip() or l.lstrip().startswith('#'):continue
                t=tok(l.strip())
                if t[0]=='config':stack.append(('config',' '.join(t[1:])))
                elif t[0]=='edit':
                    stack.append(('edit',t[1]))
                    if tuple(stack[:-1])==q+(('config','actions'),):edits.append(tuple(stack))
                elif t[0] in ('next','end'):stack.pop()
            types=[];lns=[n,tn,en,ty];ok=bool(edits)
            for e in edits:
                av,an=read(e,'action');lns.append(an)
                if not av or len(av)!=1 or av[0] not in names('system automation-action'):ok=False;continue
                at,atn=read(path('system automation-action',av[0]),'action-type');lns.append(atn)
                if at not in (('quarantine',),('quarantine-forticlient',)):ok=False
                types.append(at)
            if event==('ioc',) and typ==('event-based',) and ok and set(types)=={('quarantine',),('quarantine-forticlient',)}:
                emit('5.1.1','PASS','automation',lns,'Enabled named stitch links explicit IOC event to both quarantine action types; execution/IoC license/high-severity behavior not verified',STITCH)
    return ir,d,rows

def baseline(name,t,profile):
    cp=profile['cd'];return b(t,cp,profile.get('b'),profile.get('a'))
def run(out):
    out.mkdir(parents=True,exist_ok=True)
    profiles=json.loads((ROOT/'profiles_mv06c.json').read_text());summary={};trans=[];remaining=[]
    def write(p,o):p.write_text(json.dumps(o,indent=2,ensure_ascii=False)+'\n')
    def tally(r):return dict(Counter(x['verdict'] for x in r))
    for name,p in sorted(profiles.items()):
        vendor=p['original']['c']['vendor'];basepath='samples_mv06b' if vendor=='juniper' else 'samples_mv06a'
        t=(ROOT/basepath/(name+'.txt')).read_text();e=(ROOT/'samples_mv06c'/(name+'.txt')).read_text()
        orig=p['original'];en=p['enriched']
        x=baseline(name,t,orig);y=evaluate(t,orig['cd'],orig.get('b'),orig.get('a'),orig['c'])
        z=baseline(name,e,en);w=evaluate(e,en['cd'],en.get('b'),en.get('a'),en['c'])
        assert x[:2]==y[:2] and z[:2]==w[:2] and evaluate(t)==b(t)
        ref=ROOT/('results_mv06b' if vendor=='juniper' else 'results_mv06a')/name/'enriched.json'
        assert x[2]==json.loads(ref.read_text())
        dest=out/name;dest.mkdir(exist_ok=True)
        for f,r in [('baseline',x[2]),('same',y[2]),('enriched_baseline',z[2]),('enriched',w[2]),('enriched_normalized',w[0]),('enriched_diagnostics',w[1])]:write(dest/(f+'.json'),r)
        summary[name]={'strict':tally(b(t)[2]),'baseline':tally(x[2]),'mv06c_same':tally(y[2]),'enriched_baseline':tally(z[2]),'mv06c_enriched':tally(w[2])}
        for a0,a1,a2,a3 in zip(x[2],y[2],z[2],w[2]):
            assert a0['id']==a1['id']==a2['id']==a3['id']
            if a0['verdict']!='UNKNOWN':assert a0==a1
            if a2['verdict']!='UNKNOWN':assert a2==a3
            for label,u,v in [('same_input_engine',a0,a1),('enriched_evidence_previous',a0,a2),('enriched_engine',a2,a3),('baseline_to_final',a0,a3)]:
                if u['verdict']!=v['verdict']:trans.append(dict(sample=name,comparison=label,id=u['id'],title=u['title'],before=u['verdict'],after=v['verdict'],reason=v['reason'],detail=v.get('evidence_detail','')))
            if a3['verdict']=='UNKNOWN':remaining.append(dict(sample=name,id=a3['id'],title=a3['title'],reason=a3['reason']))
    write(out/'summary.json',summary)
    for f,items,keys in [('transitions',trans,['sample','comparison','id','title','before','after','reason','detail']),('remaining_unknown',remaining,['sample','id','title','reason'])]:
        with (out/(f+'.csv')).open('w',newline='',encoding='utf8') as fp:
            wr=csv.DictWriter(fp,fieldnames=keys);wr.writeheader();wr.writerows(items)
    print(json.dumps(summary,indent=2))
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--out',type=Path,required=True);run(p.parse_args().out)
