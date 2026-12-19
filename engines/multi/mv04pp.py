"""Conservative extension of external candidate rules. No completeness inferred."""
import argparse,csv,json,re
from collections import Counter
from pathlib import Path
from mv04plus import evaluate as previous
from mv03 import parse_j,parse_f
ROOT=Path(__file__).resolve().parent
# Explicit prohibited settings in the supplied source criteria.
J_BAD={'3.1.1':r'^interfaces dl\d+ .*\bincoming-map accept-all(?: |$)', '3.1.3':r'^interfaces dl\d+ .*\bincoming-map(?: |$)', '3.5':r'^interfaces \S+ unit \d+ proxy-arp(?: |$)', '4.2.3':r'^protocols isis .*\bno-authentication-check(?: |$)', '4.2.4':r'^protocols isis .*\bloose-authentication-check(?: |$)', '4.2.5':r'^protocols isis .*\bno-hello-authentication(?: |$)', '4.2.6':r'^protocols isis .*\bno-psnp-authentication(?: |$)', '4.2.7':r'^protocols isis .*\bno-csnp-authentication(?: |$)', '4.5.2':r'^protocols rip .*\bno-check-zero(?: |$)', '4.6.2':r'^(?:protocols|interfaces) .*\bbfd-liveness-detection authentication loose-check(?: |$)', '6.6.13':r'^system login user \S+ authentication ssh-(?:rsa|dsa|ecdsa|ed25519)(?: |$)', '6.9.3':r'^system root-authentication ssh-(?:rsa|dsa|ecdsa|ed25519)(?: |$)', '6.7.7':r'^system ntp authentication-key \d+ type (?:md5|sha1)(?: |$)'}
J_PRESENT={'3.10':'interfaces lo0 unit 0 family inet filter input', '4.9.1':'protocols neighbor-discovery secure cryptographic-address','6.10.2.2':'system services web-management https','6.10.5.2':'system services rest https','6.10.5.3':'system services rest https server-certificate','6.10.5.4':'system services rest https mutual-authentication','6.10.5.8':'system services rest control allowed-sources','6.10.5.10':'system services rest https addresses','6.23':'system pic-console-authentication encrypted-password','6.4.1':'system diag-port-authentication encrypted-password'}
J_NUM={'6.10.3.2':'system services xnm-ssl connection-limit','6.10.3.3':'system services xnm-ssl rate-limit','6.10.4.1':'system services netconf ssh rate-limit','6.10.4.2':'system services netconf ssh connection-limit','6.10.5.9':'system services rest control connection-limit'}
# Presence is only a subcriterion for several firewall/profile rules.
F_PROFILE={'2.4.8':('firewall local-in-policy','virtual-patch','enable'),'4.1.1':('ips sensor','scan-botnet-connections','block'),'4.3.1':('dnsfilter profile','block-botnet','enable'),'4.3.2':('dnsfilter profile','log-all-domain','enable'),'4.3.3':('firewall policy','dnsfilter-profile',None),'4.5.2':('application list','enforce-default-app-port','enable')}
J_IDS=set(J_BAD)|set(J_PRESENT)|set(J_NUM)|{'6.1.4','6.6.3','6.6.6','3.2.2'}
F_IDS=set(F_PROFILE)|{'2.1.5','2.3.1','2.4.6','3.3','5.1.1'}
def evaluate(text):
    ir,d,rows=previous(text);jun=d['vendor']=='juniper'
    records=parse_j(text)[0] if jun else parse_f(text)[0]
    def out(v,why,ls=()):return v,why,sorted(set(ls))
    def unk(why='MISSING_OR_INCOMPLETE_EVIDENCE',ls=()):return out('UNKNOWN',why,ls)
    def bad(ls):return out('FAIL','EXPLICIT_SOURCE_CANDIDATE_VIOLATION',ls) if ls else unk('ABSENCE_NOT_ATTESTED')
    def positive(ls):return out('PASS','EXPLICIT_SOURCE_CANDIDATE_WITNESS',ls) if ls else unk()
    def jm(p):
        p=p.split();return [(n,t[len(p):]) for n,t in records if t[:len(p)]==p]
    def js(i):
        if i in J_BAD:
            # Quote tokens containing whitespace to prevent description strings
            # being interpreted as commands. Regex sees only actual path tokens.
            return bad([n for n,t in records if re.search(J_BAD[i],' '.join(x if not any(c.isspace() for c in x) else '<quoted-value>' for x in t))])
        if i in J_PRESENT:
            vals=jm(J_PRESENT[i]);ls=[n for n,v in vals if v or i in ('6.10.2.2','6.10.5.2','6.10.5.4')]
            # Filter existence is not filter effectiveness, and secret existence is not strength.
            return unk('SUBCRITERION_WITNESS_ONLY',ls) if ls and i in ('3.10','6.23','6.4.1') else positive(ls)
        if i in J_NUM:
            vals=jm(J_NUM[i]);return positive([n for n,v in vals]) if vals and len({tuple(v) for n,v in vals})==1 and all(len(v)==1 and v[0].isdigit() and int(v[0])>0 for n,v in vals) else unk()
        if i=='6.1.4':return positive([n for n,v in jm('system accounting events') if 'interactive-commands' in v])
        if i=='6.6.3':
            groups={}
            for n,v in jm('system login class'):
                if len(v)==3 and v[1]=='idle-timeout':groups.setdefault(v[0],[]).append((n,v[2]))
            return bad([n for vs in groups.values() if len({v for n,v in vs})==1 for n,v in vs if v.isdigit() and (int(v)==0 or int(v)>15)])
        if i=='6.6.6':
            groups={}
            for n,v in jm('system login user'):
                if len(v)==3 and v[1]=='class':groups.setdefault(v[0],[]).append((n,v[2]))
            ls=[n for vs in groups.values() if len({v for n,v in vs})==1 for n,v in vs[:1] if v in ('super-user','superuser','read-only','operator','unauthorized')];return bad(ls) if len(ls)>=2 else unk('USER_INVENTORY_NOT_ATTESTED')
        if i=='3.2.2':
            groups={}
            for n,t in records:
                if t[0]=='interfaces' and 'vrrp-group' in t:
                    k=t.index('vrrp-group');v=t[k+2:];
                    if len(v)==2 and v[0]=='authentication-type':groups.setdefault(tuple(t[:k+2]),[]).append((n,v[1]))
            return bad([n for vs in groups.values() if len({v for n,v in vs})==1 for n,v in vs if v!='md5'])
        raise AssertionError(i)
    def fg(block,key):
        groups={}
        for n,p,k,q,v in records:
            if p and p[0]==('config',block) and q==key:groups.setdefault(p,[]).append((n,k,tuple(v)))
        return [(p,n,v) for p,vs in groups.items() if len({v for n,k,v in vs})==1 and all(k=='set' for n,k,v in vs) for n,k,v in vs]
    def fs(i):
        if i in F_PROFILE:
            b,k,v=F_PROFILE[i];ls=[n for p,n,w in fg(b,k) if (w==(v,) if v is not None else len(w)==1 and bool(w[0]))];return unk('PROFILE_OR_POLICY_WITNESS_REQUIRES_SCOPE',ls) if ls else unk('PROFILE_WITNESS_MISSING')
        if i=='2.1.5':
            vals=[(n,v) for p,n,v in fg('system global','hostname') if len(p)==1 and len(v)==1];return bad([n for n,v in vals if re.fullmatch(r'(?:FortiGate[- ]?\w*|FG[A-Z0-9]{2,6}[A-Z]{2}\d{6,})',v[0])]) if vals else unk()
        if i=='2.3.1':
            ls=[n for p,n,v in fg('system snmp community','status') if v==('enable',)];return bad(ls) if ls else unk('SNMP_COMMUNITY_AND_USER_INVENTORY_NOT_ATTESTED')
        if i=='2.4.6':
            ls=[n for n,p,k,q,v in records if len(p)==2 and p[0] in (('config','firewall local-in-policy'),('config','firewall local-in-policy6')) and p[1][0]=='edit'];return unk('LOCAL_IN_POLICY_EFFECTIVENESS_NOT_ATTESTED',ls) if ls else unk()
        if i=='3.3':
            ls=[n for k in ('internet-service-src-name','internet-service-name') for p,n,v in fg('firewall policy',k) if {'Tor-Exit.Node','Tor-Relay.Node'}&set(v)];return unk('ISDB_POLICY_ACTION_AND_COVERAGE_NOT_ATTESTED',ls) if ls else unk()
        if i=='5.1.1':
            vals=[(n,v) for p,n,v in fg('system automation-stitch','status') if p==(('config','system automation-stitch'),('edit','Compromised Host Quarantine'))];return bad([n for n,v in vals if v==('disable',)]) if any(v==('disable',) for n,v in vals) else unk('AUTOMATION_TRIGGER_ACTION_NOT_ATTESTED',[n for n,v in vals])
        raise AssertionError(i)
    for r in rows:
        i=r['id'].split('JUNOS-' if jun else 'FORTIGATE-',1)[1]
        if i not in (J_IDS if jun else F_IDS):continue
        assert not r['implemented'] and r['verdict']=='UNKNOWN',i
        v,why,ls=(js(i) if jun else fs(i)) if d['audit_candidate_scope_ok'] else unk('UNRESOLVED_EFFECTIVE_SCOPE')
        r.update(verdict=v,reason=why,lines=ls,implemented=True,qualification='SOURCE_CANDIDATE_ONLY',evaluation_layer='MV04PP_DIAGNOSTIC_ONLY' if (not jun and i in set(F_PROFILE)|{'2.4.6','3.3'}) or (jun and i in {'3.10','6.23','6.4.1'}) else 'MV04PP_PARTIAL')
    return ir,d,rows

def main():
    p=argparse.ArgumentParser();p.add_argument('--out',type=Path,default=ROOT/'results_pp');a=p.parse_args();a.out.mkdir(parents=True,exist_ok=True);summary={}
    for cfg in sorted((ROOT/'samples').glob('*/*.txt')):
        text=cfg.read_text(encoding='utf-8-sig');ir,d,rows=evaluate(text);old=previous(text)[2];o=a.out/cfg.stem;o.mkdir(exist_ok=True)
        for name,obj in [('normalized',ir),('diagnostics',d),('audit',rows)]: (o/(name+'.json')).write_text(json.dumps(obj,indent=2,ensure_ascii=False)+'\n')
        with (o/'audit.csv').open('w') as f:w=csv.DictWriter(f,fieldnames=list(rows[0]));w.writeheader();w.writerows(rows)
        summary[cfg.stem]={'counts':dict(Counter(r['verdict'] for r in rows)),'before':dict(Counter(r['verdict'] for r in old)),'unknown_reasons':dict(Counter(r['reason'] for r in rows if r['verdict']=='UNKNOWN')),'implemented':sum(r['implemented'] for r in rows)}
    (a.out/'summary.json').write_text(json.dumps(summary,indent=2)+'\n');print(json.dumps(summary,indent=2))
if __name__=='__main__':main()
