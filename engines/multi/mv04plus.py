"""Additional structured candidate controls. No default/absence inference.
Source: bundled TMAegis catalogue, not independently verified official CIS.
"""
import argparse,csv,json,re,ipaddress
from collections import Counter
from pathlib import Path
from mv04 import evaluate as base_evaluate, integer, exact, ROOT, RULES
from mv03 import parse_j,parse_f

# Values are source-catalogue predicates, not generic vendor defaults.
J_SCALAR={
 '6.18':('system time-zone',lambda v:v in [('UTC',),('GMT',)]),
 '6.6.10':('system login password minimum-changes',integer(4,100000)),
 '6.6.11':('system login password minimum-length',integer(10,100000)),
 '6.6.12':('system login password format',exact('sha512')),
 '6.6.1.1':('system login retry-options tries-before-disconnect',integer(1,3)),
 '6.6.1.2':('system login retry-options backoff-threshold',integer(1,2)),
 '6.6.1.3':('system login retry-options backoff-factor',integer(5,10)),
 '6.6.1.4':('system login retry-options minimum-time',integer(20,60)),
 '6.6.1.5':('system login retry-options lockout-period',integer(30,100000)),
 '6.6.9':('system login password change-type',exact('character-sets')),
}
# Presence controls: only a positive witness, not proof from absence.
J_PRESENT={
 '6.10.1.13':'system services ssh no-public-keys',
 '6.11.3':'system ports console disable',
 '6.11.4':'system ports console insecure',
 '6.11.5':'system ports console log-out-on-disconnect',
 '6.14':'system encrypt-configuration-files',
 '6.15':'system no-multicast-echo',
 '6.16':'system no-ping-record-route',
 '6.17':'system no-ping-time-stamp',
 '6.20':'system default-address-selection',
 '6.21':'system no-redirects',
 '6.2.1':'system archival configuration transfer-on-commit',
 '6.5.3':'system internet-options no-source-quench',
 '6.5.4':'system internet-options tcp-drop-synfin-set',
 '6.5.5':'system internet-options no-tcp-reset drop-all-tcp',
}
# Prohibited explicit settings, do not infer absence.
J_FORBID={
 '6.10.2.1':'system services web-management http',
 '6.10.3.1':'system services xnm-clear-text',
 '6.10.3.4':'system services xnm-ssl sslv3-support',
 '6.10.5.1':'system services rest http',
 '6.10.5.7':'system services rest enable-explorer',
 '6.10.8':'system services ftp',
 '6.10.9':'system services finger',
 '6.13':'system autoinstallation',
}
J_SPECIAL={'3.8','3.9','6.12.1','6.12.2','6.12.3','6.12.4','6.12.5','6.12.6','6.1.1','6.1.2','6.1.3','6.3.1','6.7.1','6.7.2','6.7.3','6.8.1','6.2.2','6.2.3'}
F_SCALAR={
 '2.5.1':[('system ha','mode',lambda v:v in [('a-p',),('a-a',)])],
 '2.5.4':[('system ha','group-id',integer(1,100000))],
 '2.4.7':[('system global','admin-port',lambda v:len(v)==1 and v[0].isdigit() and 1<=int(v[0])<=65535 and int(v[0])!=80),('system global','admin-sport',lambda v:len(v)==1 and v[0].isdigit() and 1<=int(v[0])<=65535 and int(v[0])!=443)],
 '2.3.4':[('system snmp sysinfo','trap-free-memory-threshold',exact('20')),('system snmp sysinfo','trap-freeable-memory-threshold',exact('50'))],
 '4.2.1':[('system autoupdate schedule','status',exact('enable')),('system autoupdate schedule','frequency',exact('automatic'))],
 '4.2.4':[('antivirus settings','machine-learning-detection',exact('enable'))],
 '4.2.5':[('antivirus settings','grayware',exact('enable'))],
 '4.2.6':[('system fortiguard','sandbox-inline-scan',exact('enable'))],
 '7.2.1':[('log syslogd setting','status',exact('enable'))],
 '7.3.1':[('log fortianalyzer setting','reliable',exact('enable')),('log fortianalyzer setting','enc-algorithm',exact('high'))],
 '7.3.2':[('log syslogd setting','mode',exact('reliable')),('log syslogd setting','enc-algorithm',exact('high'))],
 '7.3.3':[('log syslogd setting','mode',exact('reliable')),('log syslogd setting','enc-algorithm',exact('high'))],
}
# Universal inventory tests: an explicit violating instance is enough for FAIL;
# PASS requires independent scope closure, not implemented in this version.
F_FORBID={
 '1.2':('system zone','intrazone',lambda v:v==('allow',)),
 '2.3.2':('system snmp user','notify-hosts',lambda v:'0.0.0.0' in v),
 '2.3.3':('system snmp user','queries',lambda v:v==('enable',)),
 '2.4.2':('system admin','trusthost1',lambda v:v==('0.0.0.0','0.0.0.0')),
 '2.4.5':('system interface','allowaccess',lambda v:bool({'http','telnet'}&set(v))),
 '3.4':('firewall policy','logtraffic',lambda v:v in [('disable',),('utm',)]),
 '4.2.3':('antivirus profile','outbreak-prevention',lambda v:v in [('disable',),('monitor',)]),
}
F_SPECIAL={'2.5.2','2.5.3','2.4.1','3.2','6.1.1','6.1.2','7.1.1'}
J_IDS=set(J_SCALAR)|set(J_PRESENT)|set(J_FORBID)|J_SPECIAL
F_IDS=set(F_SCALAR)|set(F_FORBID)|F_SPECIAL

def evaluate(text):
    ir,diag,rows=base_evaluate(text); jun=diag['vendor']=='juniper'
    if jun: records,_=parse_j(text)
    else: records,_,_=parse_f(text)
    def res(v,why,lines=()):return v,why,sorted(set(lines))
    def unknown(why='MISSING_OR_CONFLICTING_EXPLICIT_VALUE'):return res('UNKNOWN',why)
    def jmatch(prefix):
        p=prefix.split();return [(n,tuple(t[len(p):])) for n,t in records if t[:len(p)]==p]
    def scalar(vals,pred):
        if not vals or len({v for n,v in vals})!=1:return unknown()
        v=vals[0][1]
        if not v:return unknown()
        return res('PASS' if pred(v) else 'FAIL','EXPLICIT_SOURCE_CANDIDATE_CRITERION',[n for n,_ in vals])
    def witness(vals,why='EXPLICIT_POSITIVE_WITNESS'):
        return res('PASS',why,[n for n,_ in vals]) if vals else unknown('POSITIVE_WITNESS_MISSING')
    def forbidden(vals):return res('FAIL','EXPLICIT_FORBIDDEN_SETTING',[n for n,_ in vals]) if vals else unknown('ABSENCE_NOT_ATTESTED')
    def conj(out):
        v='FAIL' if any(x[0]=='FAIL' for x in out) else 'PASS' if all(x[0]=='PASS' for x in out) else 'UNKNOWN'
        return res(v,'EXPLICIT_CONJUNCTION' if v!='UNKNOWN' else 'INCOMPLETE_CONJUNCTION',sum([x[2] for x in out],[]))
    def js(i):
        if i in J_SCALAR:
            p,fn=J_SCALAR[i];return scalar(jmatch(p),fn)
        if i in J_PRESENT:return witness([(n,v) for n,v in jmatch(J_PRESENT[i]) if not v])
        if i in J_FORBID:return forbidden(jmatch(J_FORBID[i]))
        if i=='3.8':return witness([(n,v) for n,v in jmatch('interfaces lo0 unit 0 family inet address') if len(v)>=1])
        if i=='3.9':
            vals=[(n,t) for n,t in records if len(t)>=8 and t[:3]==['interfaces','lo0','unit'] and t[4:7]==['family','inet','address']]
            return forbidden(vals) if len({(t[3],t[7]) for n,t in vals})>1 else unknown('LOOPBACK_INVENTORY_NOT_ATTESTED')
        if i in ('6.12.1','6.12.2'):
            vals=[(n,v) for n,v in jmatch('system syslog host') if len(v)>=3 and v[1]=='any' and v[2] in ('any','info')]
            return witness(vals) if len({v[0] for _,v in vals}) >= (2 if i.endswith('.2') else 1) else unknown('SYSLOG_HOST_WITNESS_MISSING')
        if i in ('6.12.3','6.12.4','6.12.5'):
            fac={'6.12.3':'firewall','6.12.4':'authorization','6.12.5':'interactive-commands'}[i]
            return witness([(n,v) for n,v in jmatch('system syslog file') if len(v)>=3 and v[1:3]==(fac,'any')])
        if i=='6.12.6':
            vals=jmatch('system syslog file messages');return conj([witness([(n,v) for n,v in vals if v[:2] in [('authorization','info'),('authorization','any')]]),witness([(n,v) for n,v in vals if len(v)>=2 and v[0]=='any' and v[1] in ('critical','error','warning','notice','info','any')])])
        if i=='6.1.1':return witness([(n,v) for n,v in jmatch('system accounting destination') if len(v)>=3 and v[0] in ('radius','tacplus') and v[1]=='server'])
        if i in ('6.1.2','6.1.3'):return witness([(n,v) for n,v in jmatch('system accounting events') if ('login' if i.endswith('.2') else 'change-log') in v])
        if i=='6.3.1':return witness([(n,v) for n,v in jmatch('system authentication-order') if set(v)&{'radius','tacplus'}])
        if i in ('6.7.1','6.7.2'):
            vals=[(n,v) for n,v in jmatch('system ntp server') if v];return witness(vals) if len({v[0] for n,v in vals}) >= (3 if i.endswith('.2') else 1) else unknown('NTP_SERVER_WITNESS_MISSING')
        if i=='6.7.3':return witness([(n,v) for n,v in jmatch('system ntp boot-server') if v])
        if i=='6.8.1':return witness([(n,v) for p in ('system radius-server','system tacplus-server') for n,v in jmatch(p) if v])
        if i=='6.2.2':return witness([(n,v) for n,v in jmatch('system archival configuration archive-sites') if v and v[0].startswith('scp://')])
        if i=='6.2.3':return forbidden([(n,v) for n,v in jmatch('system archival configuration archive-sites') if v and v[0].startswith(('ftp://','file://','tftp://'))])
        raise AssertionError(i)
    def fgvals(block,key,path=None):
        # No last-write assumption: conflicting writes or unset invalidate a field.
        groups={}
        for n,p,k,q,v in records:
            if not p or p[0]!=('config',block) or q!=key or (path is not None and p!=path):continue
            groups.setdefault(p,[]).append((n,k,tuple(v)))
        return [(n,v) for p,vs in groups.items() if len({v for n,k,v in vs})==1 and all(k=='set' for n,k,v in vs) for n,k,v in vs]
    def fs(i):
        if i in F_SCALAR:return conj([scalar(fgvals(b,k,(('config',b),)),p) for b,k,p in F_SCALAR[i]])
        if i in F_FORBID:
            b,k,p=F_FORBID[i];return forbidden([(n,v) for n,v in fgvals(b,k) if p(v)])
        if i=='2.5.2':return witness([(n,v) for n,v in fgvals('system ha','monitor',(('config','system ha'),)) if v])
        if i=='2.5.3':
            return conj([scalar(fgvals('system ha','ha-mgmt-status',(('config','system ha'),)),exact('enable')),witness([(n,v) for p in {p for n,p,k,q,v in records if p[:2]==(('config','system ha'),('config','ha-mgmt-interfaces')) and len(p)==3} for n,v in fgvals('system ha','interface',p) if v])])
        if i=='2.4.1':return forbidden([(n,v) for n,p,k,q,v in records if p[:2]==(('config','system admin'),('edit','admin'))])
        if i=='3.2':
            paths={p for n,p,k,q,v in records if p and p[0]==('config','firewall policy') and len(p)==2}
            bad=[]
            for p in paths:
                if any(v==('accept',) for n,v in fgvals('firewall policy','action',p)):
                    bad.extend((n,v) for n,v in fgvals('firewall policy','service',p) if 'ALL' in v)
            return forbidden(bad)
        if i=='6.1.1':return forbidden([(n,v) for n,v in fgvals('vpn ssl settings','servercert',(('config','vpn ssl settings'),)) if v==('Fortinet_Factory',)])
        if i=='6.1.2':return conj([scalar(fgvals('vpn ssl settings',k,(('config','vpn ssl settings'),)),exact(v)) for k,v in [('ssl-max-proto-ver','tls1-3'),('ssl-min-proto-ver','tls1-2'),('algorithm','high')]])
        if i=='7.1.1':
            keys={q for n,p,k,q,v in records if p==(('config','log eventfilter'),)}
            return forbidden([(n,v) for q in keys for n,v in fgvals('log eventfilter',q,(('config','log eventfilter'),)) if v==('disable',)])
        raise AssertionError(i)
    for r in rows:
        i=r['id'].split('JUNOS-' if jun else 'FORTIGATE-',1)[1]
        if i not in (J_IDS if jun else F_IDS):continue
        assert not r['implemented'] and r['verdict']=='UNKNOWN',i
        v,why,lines=(js(i) if jun else fs(i)) if diag['audit_candidate_scope_ok'] else unknown('UNRESOLVED_EFFECTIVE_SCOPE')
        r.update(verdict=v,reason=why,lines=lines,implemented=True,qualification='SOURCE_CANDIDATE_ONLY',evaluation_layer='STRUCTURED_EXPLICIT_OR_ONE_SIDED')
    for r in rows:r.setdefault('evaluation_layer','MV04_BASE')
    return ir,diag,rows

def main():
    p=argparse.ArgumentParser();p.add_argument('--out',type=Path,default=ROOT/'results_plus');a=p.parse_args();a.out.mkdir(parents=True,exist_ok=True);summary={}
    for cfg in sorted((ROOT/'samples').glob('*/*.txt')):
        text=cfg.read_text(encoding='utf-8-sig');ir,d,rows=evaluate(text);old=base_evaluate(text)[2];out=a.out/cfg.stem;out.mkdir(exist_ok=True)
        for name,obj in [('normalized',ir),('diagnostics',d),('audit',rows)]: (out/(name+'.json')).write_text(json.dumps(obj,indent=2,ensure_ascii=False)+'\n')
        with (out/'audit.csv').open('w') as f:
            w=csv.DictWriter(f,fieldnames=list(rows[0]));w.writeheader();w.writerows(rows)
        summary[cfg.stem]={'counts':dict(Counter(r['verdict'] for r in rows)),'before':dict(Counter(r['verdict'] for r in old)),'unknown_reasons':dict(Counter(r['reason'] for r in rows if r['verdict']=='UNKNOWN')),'implemented':sum(r['implemented'] for r in rows)}
    (a.out/'summary.json').write_text(json.dumps(summary,indent=2)+'\n');print(json.dumps(summary,indent=2))
if __name__=='__main__':main()
