"""Evidence-first static audit of a limited subset of external CIS candidates.
No official equivalence asserted; no absence inferred from omitted configuration.
"""
import argparse, csv, json, re, ipaddress, hashlib
from pathlib import Path
from collections import Counter
from mv03 import run, parse_j, parse_f
from reference.router_contract_v1 import RouterContractV1
ROOT=Path(__file__).resolve().parent
RULES=json.loads((ROOT/'catalogue.json').read_text())
# Each tuple: native key, accepted values or predicate. Source catalogue criteria,
# not an independently verified official benchmark transcription.
def integer(lo,hi):
    return lambda v: len(v)==1 and v[0].isdigit() and lo<=int(v[0])<=hi
def exact(*args):return lambda v: tuple(v)==args
J={
 '6.10.1.2':('system services ssh protocol-version',exact('v2')),
 '6.10.1.3':('system services ssh connection-limit',integer(1,10)),
 '6.10.1.4':('system services ssh rate-limit',integer(1,4)),
 '6.10.1.5':('system services ssh root-login',exact('deny')),
 '6.11.1':('system ports auxiliary',exact('disable')),
 '6.11.2':('system ports auxiliary',lambda v:v in [('disable',),('insecure',)]),
}
F={
 '2.1.1':('system global/pre-login-banner',exact('enable')),
 '2.1.2':('system global/post-login-banner',exact('enable')),
 '2.1.4':('system ntp/ntpsync',exact('enable')),
 '2.1.8':('system global/ssl-static-key-ciphers',exact('disable')),
 '2.1.9':('system global/strong-crypto',exact('enable')),
 '2.1.10':('system global/admin-https-ssl-versions',exact('tlsv1-3')),
 '2.1.11':('system global/gui-cdn-usage',exact('enable')),
 '2.1.12':('system global/log-single-cpu-high',exact('enable')),
 '2.1.13':('system global/gui-display-hostname',exact('disable')),
 '2.4.4':('system global/admintimeout',integer(1,5)),
}
SPECIAL_J={'6.10.6','6.10.7','6.6.8','6.7.4','5.1','5.2','5.5'}
SPECIAL_F={'1.1','2.1.7','2.2.1','2.2.2'}
def evaluate(text):
    ir,diag=run(text); vendor=diag['vendor']; jun=vendor=='juniper'; facts={}; blocked=set()
    def put(k,v,n):facts.setdefault(k,[]).append((tuple(v),n))
    if jun:
        records,issues=parse_j(text)
        # Inheritance, logical systems and unknown commands can change effective scope.
        scope_ok=not issues and not any(t[0] in ('groups','logical-systems') or any(x in ('apply-groups','apply-groups-except') for x in t) for _,t in records)
        for n,t in records:
            for key in [x[0] for x in J.values()]+['system login message']:
                prefix=key.split()
                if t[:len(prefix)]==prefix:put(key,t[len(prefix):],n)
    else:
        records,issues,_=parse_f(text)
        scope_ok=not issues and not re.search(r'(?m)^\s*config (?:vdom|global)\s*$',text) and not re.search(r'(?m)^#config-version=.*:vdom=[1-9]',text)
        for n,path,k,key,v in records:
            if len(path)!=1:continue
            tag=path[0][1]+'/'+key
            if k=='unset':blocked.add(tag)
            else:put(tag,v,n)
    def get(key):
        values=facts.get(key,[])
        if key in blocked or len({v for v,_ in values})!=1:return None,[]
        return values[0][0],[n for _,n in values]
    # Add only explicit, representable facts to the existing contract. Keep
    # vendor-specific evidence outside IR rather than extend Cisco-only extensions.
    if scope_ok:
        if jun:
            users={}; sources={}; conflict=set()
            for n,t in records:
                if t[:5]!=['snmp','v3','usm','local-engine','user'] or len(t)<7:continue
                name=t[5]; opt=t[6]; u=users.setdefault(name,{'username':name,'version':'3'}); sources.setdefault(name,[]).append(n)
                for prefix,field,secret in [('authentication-','authentication_algorithm','authentication_secret_configured'),('privacy-','privacy_algorithm','privacy_secret_configured')]:
                    if opt.startswith(prefix):
                        value=opt[len(prefix):]
                        if field in u and u[field]!=value: conflict.add((name,field))
                        u[field]=value
                        if len(t)>=9 and t[7] in ('authentication-password','privacy-password','authentication-key','privacy-key'):u[secret]=True
            for name,field in conflict:users[name][field]=None
            if users:
                ir['system']['snmp']['users']=list(users.values()); ir['system']['snmp']['enabled']=True
                diag['field_sources']['system.snmp.users']=sorted({n for ns in sources.values() for n in ns})
        else:
            status,ls=get('log syslogd setting/status');server,ss=get('log syslogd setting/server')
            if status==('enable',) and server and len(server)==1:
                try:
                    address=str(ipaddress.ip_address(server[0])); ir['system']['logging']['enabled']=True; ir['system']['logging']['destinations']=[{'address':address}]
                    diag['field_sources']['system.logging.destinations']=ls+ss
                except ValueError:pass
        ir=RouterContractV1.model_validate(ir).model_dump(mode='json')
    diag['mapped_field_paths']=len(diag['field_sources'])
    diag['mapped_line_numbers']=sorted({n for ns in diag['field_sources'].values() for n in ns})
    def result(verdict,why,lines=()):return verdict,why,sorted(set(lines))
    def scalar(key,pred):
        v,lines=get(key)
        if v is None or not v:return result('UNKNOWN','MISSING_OR_CONFLICTING_EXPLICIT_VALUE')
        # Cross-check fields already represented in the common contract.
        common={'system services ssh protocol-version':('ssh','version'), 'system services ssh connection-limit':('ssh','session_limit'), 'system ntp/ntpsync':('ntp','enabled')}
        if key in common:
            section,field=common[key]
            val=ir['system']['management'][section][field] if section=='ssh' else ir['system'][section][field]
            expected=(2 if v==('v2',) else 1 if v==('v1',) else None) if field=='version' else (int(v[0]) if len(v)==1 and v[0].isdigit() else None) if field=='session_limit' else (v==('enable',) if v in [('enable',),('disable',)] else None)
            if val is None or expected is None or val!=expected:return result('UNKNOWN','IR_EVIDENCE_MISMATCH',lines)
        return result('PASS' if pred(v) else 'FAIL','EXPLICIT_SOURCE_CANDIDATE_CRITERION',lines)
    def multi(items):
        outcomes=[scalar(k,p) for k,p in items]; lines=sum([x[2] for x in outcomes],[])
        if any(x[0]=='FAIL' for x in outcomes):return result('FAIL','EXPLICIT_CONJUNCTION_VIOLATION',lines)
        if all(x[0]=='PASS' for x in outcomes):return result('PASS','EXPLICIT_CONJUNCTION',lines)
        return result('UNKNOWN','INCOMPLETE_CONJUNCTION',lines)
    def j_special(i):
        if i in ('6.10.6','6.10.7'):
            p=['system','services']+(['reverse','telnet'] if i=='6.10.7' else ['telnet'])
            ns=[n for n,t in records if t[:len(p)]==p]
            return result('FAIL','EXPLICIT_FORBIDDEN_SERVICE',ns) if ns else result('UNKNOWN','ABSENCE_NOT_ATTESTED')
        if i=='6.6.8':return scalar('system login message',lambda v:bool(' '.join(v).strip()))
        if i=='6.7.4':
            vals=[(t,n) for n,t in records if t[:3]==['system','ntp','server'] and len(t)>3]
            bad=[n for t,n in vals if 'version' in t[4:] and t[-1] in ('1','2','3') and t[-2]=='version']
            # Explicit violation only; proving all servers compliant requires a closed inventory.
            return result('FAIL','EXPLICIT_NTP_VERSION_VIOLATION',bad) if bad else result('UNKNOWN','NTP_INVENTORY_NOT_ATTESTED')
        if i in ('5.1','5.2','5.5'):
            ns=[n for n,t in records if t[:2]==['snmp','community'] and len(t)>=3 and ((i=='5.1' and t[2] in ('public','private')) or (i!='5.1' and t[3:]==['authorization','read-write']))]
            return result('FAIL','EXPLICIT_SNMP_VIOLATION',ns) if ns else result('UNKNOWN','SNMP_INVENTORY_NOT_ATTESTED')
    def f_special(i):
        if i=='1.1':
            def valid(v):
                try:return len(v)==1 and not ipaddress.ip_address(v[0]).is_unspecified
                except ValueError:return False
            return scalar('system dns/primary',valid)
        if i=='2.1.7':return multi([('system auto-install/auto-install-config',exact('disable')),('system auto-install/auto-install-image',exact('disable'))])
        if i=='2.2.1':return multi([('system password-policy/status',exact('enable')),('system password-policy/apply-to',lambda v:'admin-password' in v),('system password-policy/minimum-length',integer(14,128))])
        if i=='2.2.2':return multi([('system global/admin-lockout-threshold',integer(1,3)),('system global/admin-lockout-duration',integer(1,900))])
    rows=[]
    prefix='TMA-JUNIPER-JUNOS-' if jun else 'TMA-FORTIGATE-'
    for r in RULES:
        if not r['id'].startswith(prefix) or not r['official_candidate']:continue
        i=r['id'][len(prefix):]; supported=i in (J if jun else F) or i in (SPECIAL_J if jun else SPECIAL_F)
        if r['kind']=='manual':v,why,lines=result('MANUAL','SOURCE_MANUAL')
        elif not supported:v,why,lines=result('UNKNOWN','EVALUATOR_NOT_IMPLEMENTED')
        elif not scope_ok:v,why,lines=result('UNKNOWN','UNRESOLVED_EFFECTIVE_SCOPE')
        elif i in (J if jun else F):v,why,lines=scalar(*(J if jun else F)[i])
        else:v,why,lines=(j_special if jun else f_special)(i)
        rows.append(dict(id=r['id'],title=r['title'],reference=r['reference'],verdict=v,reason=why,lines=lines,implemented=supported,qualification='SOURCE_CANDIDATE_ONLY'))
    diag['audit_candidate_scope_ok']=scope_ok
    diag['audit_ready']=False
    return ir,diag,rows

def main():
    p=argparse.ArgumentParser();p.add_argument('--out',type=Path,default=ROOT/'results_mv04');a=p.parse_args();a.out.mkdir(parents=True,exist_ok=True);summary={}
    for cfg in sorted((ROOT/'samples').glob('*/*.txt')):
        ir,d,rows=evaluate(cfg.read_text(encoding='utf-8-sig'));out=a.out/cfg.stem;out.mkdir(exist_ok=True)
        for name,obj in [('normalized',ir),('diagnostics',d),('audit',rows)]: (out/(name+'.json')).write_text(json.dumps(obj,indent=2,ensure_ascii=False)+'\n')
        with (out/'audit.csv').open('w') as f:
            w=csv.DictWriter(f,fieldnames=list(rows[0]));w.writeheader();w.writerows(rows)
        summary[cfg.stem]={'counts':dict(Counter(r['verdict'] for r in rows)),'unknown_reasons':dict(Counter(r['reason'] for r in rows if r['verdict']=='UNKNOWN')),'implemented':sum(r['implemented'] for r in rows),'source_sha256':d['source_sha256']}
    (a.out/'summary.json').write_text(json.dumps(summary,indent=2)+'\n');print(json.dumps(summary,indent=2))
if __name__=='__main__':main()
