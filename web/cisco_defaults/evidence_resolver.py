"""Conservative, read-only operational observations. No raw output in results."""
import re
from datetime import datetime, timezone, timedelta
from audit_engine.operational_evidence import normalize_evidence

COMMANDS = {'show version','show ip ssh','show crypto key mypubkey rsa','show logging','show line','show snmp user','show ntp associations','show ip interface brief'}
BAD = re.compile(r'invalid input|ambiguous command|incomplete command|unrecognized command|authorization failed|permission denied|--more--', re.I)

def observe_evidence(ir, outputs, *, collected_at, now=None):
    if hasattr(ir,'model_dump'): ir=ir.model_dump(mode='json')
    if not isinstance(ir,dict) or not isinstance(outputs,dict): raise ValueError('Expected objects')
    if set(outputs)-COMMANDS: raise ValueError('Unsupported command')
    if any(not isinstance(v,str) or len(v)>65536 for v in outputs.values()): raise ValueError('Invalid output')
    if not isinstance(collected_at,datetime) or collected_at.tzinfo is None: raise ValueError('Timezone required')
    now=now or datetime.now(timezone.utc)
    if now.tzinfo is None: raise ValueError('Timezone required')
    expected=((ir.get('system') or {}).get('identity') or {}).get('hostname')
    identity=re.findall(r'(?im)^([\w.-]+)\s+uptime\s+is\b',outputs.get('show version',''))
    verified=bool(expected and len(set(x.lower() for x in identity))==1 and identity[0].lower()==expected.lower() and not BAD.search(outputs.get('show version','')))
    fresh=timedelta(0)<=now-collected_at<=timedelta(hours=24)
    facts={}; statuses={}; blocked=[]
    def fact(key, values, command):
        values=set(values)
        status='OBSERVED' if len(values)==1 else 'CONFLICT' if values else 'UNKNOWN'
        value=next(iter(values)) if status=='OBSERVED' else None
        facts[key]={'value':value,'status':status,'command':command}
    for cmd, raw in outputs.items():
        if not verified or not fresh or not raw.strip() or BAD.search(raw):
            statuses[cmd]='BLOCKED'; continue
        statuses[cmd]='OBSERVED_PARTIAL'
        if cmd=='show ip ssh':
            # 1.99 is compatibility mode, not SSH v1-only.
            versions=re.findall(r'(?im)^SSH\s+Enabled\s*[-:]\s*version\s*([12](?:\.\d+)?)\s*$',raw)
            v=[{'1':'1','1.0':'1','1.99':'1.99','2':'2','2.0':'2'}.get(x) for x in versions]
            v=[x for x in v if x is not None]
            if re.search(r'(?im)^SSH\s+(?:Disabled|not enabled)\b',raw): v.append('disabled')
            fact('ssh_version',v,cmd)
            for key,pattern in [('ssh_timeout_seconds',r'Authentication timeout:\s*(\d+)\s*secs?'),('ssh_authentication_retries',r'Authentication retries:\s*(\d+)')]:
                fact(key,[int(x) for x in re.findall(pattern,raw,re.I) if int(x)<=65535],cmd)
        elif cmd=='show crypto key mypubkey rsa':
            try: size=normalize_evidence({'show_crypto_key_mypubkey_rsa':raw}).get('rsa_modulus_bits')
            except ValueError: facts['rsa_modulus_bits']={'value':None,'status':'CONFLICT_OR_INVALID','command':cmd}
            else: fact('rsa_modulus_bits',[] if size is None else [size],cmd)
        elif cmd=='show logging':
            fact('logging_enabled',[x.lower()=='enabled' for x in re.findall(r'(?im)^Syslog logging:\s*(enabled|disabled)\b',raw)],cmd)
        elif cmd=='show line':
            # No scope-free timeout or inference of absent hardware.
            statuses[cmd]='REQUIRES_SCOPED_REVIEW'
        elif cmd in ('show snmp user','show ntp associations','show ip interface brief'):
            statuses[cmd]='REQUIRES_INVENTORY_REVIEW'
    if not verified: blocked.append('HOSTNAME_NOT_VERIFIED')
    if not fresh: blocked.append('EVIDENCE_NOT_FRESH')
    return {'hostname_verified':verified,'fresh_24h':fresh,'facts':facts,'commands':statuses,'blockers':blocked,'automatic_application':False}
