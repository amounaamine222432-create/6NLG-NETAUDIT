"""MV06D: evidence qualification separate from the static audit.
An attestation is a review input, not independently authenticated device evidence.
No synthetic evidence can be presented as an actual audit result.
"""
import argparse,csv,json,hashlib,re,datetime as dt
from pathlib import Path
from collections import Counter
from mv06c import evaluate as c
from mv05cd import digest,J,F
from mv03 import parse_j
from mv06a import inventory
ROOT=Path(__file__).resolve().parent
SCHEMA='netaudit.evidence.v1'
VERSIONS={'juniper':'23.2R1.13','fortinet':'7.4.3'}
# Every rule has completeness gates; false checks prove a negative only after
# complete scope and applicability. NA requires independent applicability review.
# Values are booleans/null, never secrets or raw device captures.
RULES={
 J+'2.1':{'gates':['filter_inventory_complete','manual_filter_review_complete','traffic_test_scope_complete'],
          'checks':['all_required_re_filters_bound','filter_order_and_default_deny_valid','authorized_traffic_passes','unauthorized_traffic_blocked']},
 J+'4.9.1':{'gates':['ipv6_inventory_complete','applicability_reviewed'],'app':'ipv6_ndp_applicable',
          'checks':['send_supported','secure_policy_configured','pki_reference_verified','ndp_security_test_passed']},
 J+'6.14':{'gates':['platform_inventory_complete','applicability_reviewed'],'app':'encryption_control_applicable',
          'checks':['encryption_configured','key_provisioning_attested','stored_files_encrypted']},
 J+'6.23':{'gates':['hardware_inventory_complete','applicability_reviewed'],'app':'pic_console_present',
          'checks':['secret_presence_attested','pic_console_authentication_verified']},
 J+'6.3.2':{'gates':['aaa_inventory_complete','authorized_isolated_test_complete'],
          'checks':['remote_aaa_accepts_authorized_user','local_rejected_when_aaa_reachable','local_fallback_only_when_all_aaa_unavailable','aaa_restored_after_test']},
 J+'6.4.1':{'gates':['hardware_inventory_complete','applicability_reviewed'],'app':'diagnostic_port_present',
          'checks':['diagnostic_secret_presence_attested','diagnostic_authentication_verified']},
 J+'6.8.2':{'gates':['all_aaa_servers_enumerated','secret_presence_review_complete'],
          'checks':['each_server_has_secret','each_server_authentication_verified']},
 J+'6.9.1':{'gates':['root_policy_review_complete','authorized_secret_process_review_complete'],
          'checks':['root_password_policy_satisfied','root_password_set_attested']},
 F+'2.4.8':{'gates':['local_in_inventory_complete','management_interface_scope_complete','license_database_review_complete'],
          'checks':['firmware_license_valid','fmwp_database_available','all_management_accept_policies_patched','coverage_verified']},
 F+'3.3':{'gates':['isdb_inventory_complete','policy_order_review_complete','traffic_test_scope_complete'],
          'checks':['all_required_isdb_objects_resolved','all_required_ingress_denies','all_required_egress_denies','deny_logging_enabled','denies_precede_accepts','required_flows_blocked']},
}
def sha(raw):return hashlib.sha256(raw).hexdigest()
def keys_exact(obj,keys,label):
    if type(obj) is not dict or set(obj)!=set(keys):raise ValueError('invalid '+label+' fields')
def identifier(s):
    return isinstance(s,str) and bool(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,63}',s))
def exact_date(s):
    if not isinstance(s,str) or not re.fullmatch(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z',s):raise ValueError('invalid UTC timestamp')
    try:return dt.datetime.strptime(s,'%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=dt.timezone.utc)
    except ValueError:raise ValueError('invalid UTC timestamp') from None
def json_read(path):
    if not path.is_file() or path.is_symlink() or path.stat().st_size>262144:raise ValueError('invalid evidence file')
    raw=path.read_bytes()
    def unique(pairs):
        out={}
        for k,v in pairs:
            if k in out:raise ValueError('duplicate JSON key')
            out[k]=v
        return out
    try:return raw,json.loads(raw.decode('utf8'),object_pairs_hook=unique)
    except (UnicodeDecodeError,json.JSONDecodeError):raise ValueError('invalid evidence JSON') from None

def validate_package(directory,text,vendor,version,device_id,now=None):
    """Verify integrity, binding, schema and dates; NOT factual truth or signer identity."""
    directory=Path(directory)
    if directory.is_symlink():raise ValueError('symlink evidence directory')
    raw,m=json_read(directory/'manifest.json')
    keys_exact(m,{'schema','mode','vendor','software_version','device_id','config_sha256','collected_at','reviewed_at','reviewer_id','observations_file','observations_sha256'},'manifest')
    if m['schema']!=SCHEMA or m['mode'] not in ('LAB_SYNTHETIC','REVIEWED_ATTESTATION'):raise ValueError('invalid mode/schema')
    if vendor not in VERSIONS or m['vendor']!=vendor or version!=VERSIONS[vendor] or m['software_version']!=version:raise ValueError('vendor/version mismatch')
    if not identifier(device_id) or m['device_id']!=device_id or not identifier(m['reviewer_id']):raise ValueError('device/reviewer binding mismatch')
    if m['config_sha256']!=digest(text):raise ValueError('config hash mismatch')
    if m['observations_file']!='observations.json':raise ValueError('invalid observations path')
    collected=exact_date(m['collected_at']);reviewed=exact_date(m['reviewed_at'])
    if reviewed<collected:raise ValueError('review predates collection')
    if m['mode']=='REVIEWED_ATTESTATION':
        now=now or dt.datetime.now(dt.timezone.utc)
        if now.tzinfo is None:raise ValueError('now must be timezone-aware')
        if reviewed>now or now-collected>dt.timedelta(days=30):raise ValueError('stale or future evidence')
        if m['reviewer_id'].startswith('lab-') or device_id.startswith('lab-'):raise ValueError('synthetic identifiers in reviewed mode')
    elif not (device_id.startswith('lab-') and m['reviewer_id']=='lab-synthetic'):
        raise ValueError('LAB identifiers required')
    raw,obs=json_read(directory/'observations.json')
    if m['observations_sha256']!=sha(raw):raise ValueError('observation hash mismatch')
    keys_exact(obs,{'schema','observations'},'observations')
    if obs['schema']!=SCHEMA or type(obs['observations']) is not list:raise ValueError('invalid observations schema')
    prefix=J if vendor=='juniper' else F;by={}
    for row in obs['observations']:
        keys_exact(row,{'rule_id','facts','evidence_id','artifact_sha256'},'observation')
        i=row['rule_id']
        if not isinstance(i,str) or i not in RULES or not i.startswith(prefix) or i in by:raise ValueError('unknown/duplicate/wrong vendor rule')
        if not identifier(row['evidence_id']) or row['evidence_id'] in {v['evidence_id'] for v in by.values()}:raise ValueError('invalid/duplicate evidence id')
        if row['artifact_sha256'] is not None and (not isinstance(row['artifact_sha256'],str) or not re.fullmatch(r'[0-9a-f]{64}',row['artifact_sha256'])):raise ValueError('invalid external artifact fingerprint')
        rule=RULES[i];fields=set(rule['gates']+rule['checks']+([rule['app']] if 'app' in rule else []))
        keys_exact(row['facts'],fields,'facts')
        if any(v is not None and type(v) is not bool for v in row['facts'].values()):raise ValueError('facts must be boolean or null')
        by[i]=row
    return m,by

def qualify(rule,obs):
    if obs is None:return 'UNKNOWN','NO_ATTESTATION',[]
    facts=obs['facts']
    missing=[k for k in rule['gates'] if facts[k] is not True]
    if missing:return 'UNKNOWN','INCOMPLETE_SCOPE',missing
    if 'app' in rule:
        app=facts[rule['app']]
        if app is None:return 'UNKNOWN','APPLICABILITY_UNDETERMINED',[rule['app']]
        if app is False:
            contradiction=[k for k in rule['checks'] if facts[k] is not None]
            if contradiction:return 'UNKNOWN','CONTRADICTORY_NON_APPLICABILITY',contradiction
            return 'NA','REVIEWED_NON_APPLICABILITY',[]
    failed=[k for k in rule['checks'] if facts[k] is False]
    if failed:return 'FAIL','ATTESTED_NEGATIVE_CRITERION',failed
    missing=[k for k in rule['checks'] if facts[k] is None]
    if missing:return 'UNKNOWN','INCOMPLETE_CRITERION',missing
    return 'PASS','ALL_ATTESTED_CRITERIA_SATISFIED',[]

def consistency(text,vendor,i,v):
    """Limited contradiction checks for reviewed mode, never a positive runtime proof."""
    if vendor=='juniper':
        rec,issues=parse_j(text)
        if issues:return False
        def h(p):
            p=p.split();return [t[len(p):] for n,t in rec if t[:len(p)]==p]
        if i==J+'4.9.1' and v=='NA':
            return not any('inet6' in t or 'neighbor-discovery' in t or 'ipv6' in t for n,t in rec if t[:1] in (['interfaces'],['protocols'],['routing-instances']))
        if v!='PASS':return True
        if i==J+'2.1':return any(t[:2]==['interfaces','lo0'] and 'filter' in t and 'input' in t for n,t in rec)
        if i==J+'4.9.1':return bool(h('protocols neighbor-discovery secure cryptographic-address key-pair'))
        if i==J+'6.14':return h('system encrypt-configuration-files')==[[]]
        if i==J+'6.23':return bool(h('system pic-console-authentication encrypted-password'))
        if i==J+'6.4.1':return bool(h('system diag-port-authentication encrypted-password'))
        if i==J+'6.9.1':return bool(h('system root-authentication encrypted-password'))
        if i==J+'6.3.2':
            order=h('system authentication-order')
            return bool(order and any(x in ('tacplus','radius') for t in order for x in t) and not any('password' in t for t in order))
        if i==J+'6.8.2':
            servers={}
            for p in ('system tacplus-server','system radius-server'):
                for t in h(p):
                    if t:servers.setdefault((p,t[0]),[]).append(t[1:])
            return bool(servers) and all(any(len(t)==2 and t[0]=='secret' for t in ts) for ts in servers.values())
    elif v=='PASS':
        inv=inventory(text)
        if inv is None:return False
        blocks,fields=inv
        def get(b,n,k):return fields.get(((('config',b),('edit',n)),k),(None,None))[0]
        if i==F+'2.4.8':
            policies=blocks.get('firewall local-in-policy',set())
            accepting=[n for n in policies if get('firewall local-in-policy',n,'action')==('accept',)]
            return bool(accepting) and all(get('firewall local-in-policy',n,'status')==('enable',) and get('firewall local-in-policy',n,'virtual-patch')==('enable',) for n in accepting)
        if i==F+'3.3':
            policies=blocks.get('firewall policy',set());ib={'Tor-Exit.Node','Tor-Relay.Node','Censys-Scanner','Shodan-Scanner','Botnet-C&C.Server','Phishing-Phishing.Server','Proxy-Proxy.Server','Spam-Spamming.Server','VPN-Anonymous.VPN','Malicious-Malicious.Server'}
            ob=ib-{'Tor-Exit.Node','Censys-Scanner','Shodan-Scanner'}
            deny=[n for n in policies if get('firewall policy',n,'status')==('enable',) and get('firewall policy',n,'action')==('deny',) and get('firewall policy',n,'logtraffic')==('all',)]
            return any(get('firewall policy',n,'internet-service-src')==('enable',) and ib<=set(get('firewall policy',n,'internet-service-src-name') or ()) for n in deny) and any(get('firewall policy',n,'internet-service')==('enable',) and ob<=set(get('firewall policy',n,'internet-service-name') or ()) for n in deny)
    return True

def review(text,directory,device_id,cd_profile=None,profile_b=None,fortinet_profile=None,profile_c=None,now=None):
    """Return static rows unchanged, plus a distinct evidence-candidate report.
    REVIEWED_ATTESTATION is only a human assertion; it never mutates an audit verdict.
    LAB passes are hypothetical unit-test outcomes, not observations of a device.
    """
    ir,d,rows=c(text,cd_profile,profile_b,fortinet_profile,profile_c)
    vendor=d['vendor'];version=ir['device'].get('software_version')
    m,obs=validate_package(directory,text,vendor,version,device_id,now)
    if m['mode']=='REVIEWED_ATTESTATION' and any(x is not None for x in (cd_profile,profile_b,fortinet_profile,profile_c)):raise ValueError('reviewed mode cannot use synthetic profiles')
    prefix=J if vendor=='juniper' else F;by={r['id']:r for r in rows}
    out=[]
    for i,rule in RULES.items():
        if not i.startswith(prefix):continue
        base=by[i]['verdict'];row=obs.get(i)
        if base!='UNKNOWN':
            v,reason,missing=base,'EXISTING_VERDICT_PRESERVED',[]
        elif not d['audit_candidate_scope_ok']:
            v,reason,missing='UNKNOWN','STATIC_SCOPE_UNQUALIFIED',[]
        else:
            v,reason,missing=qualify(rule,row)
            if m['mode']=='REVIEWED_ATTESTATION' and v!='UNKNOWN' and not row['artifact_sha256']:
                v,reason,missing='UNKNOWN','MISSING_EXTERNAL_ARTIFACT_FINGERPRINT',[]
            if m['mode']=='REVIEWED_ATTESTATION' and v in ('PASS','NA') and not consistency(text,vendor,i,v):
                v,reason,missing='UNKNOWN','STATIC_CONTRADICTION_OR_UNSUPPORTED_SYNTAX',[]
        out.append(dict(id=i,static_verdict=base,candidate_verdict=v,candidate_reason=reason,missing_or_negative_fields=missing,
                        evidence_id=row['evidence_id'] if row else None,artifact_sha256=row['artifact_sha256'] if row else None,
                        qualification='HYPOTHETICAL_SYNTHETIC_ONLY' if m['mode']=='LAB_SYNTHETIC' else 'HUMAN_ATTESTATION_CANDIDATE_NOT_AUTHENTICATED',
                        actual_audit_verdict=base))
    return ir,d,rows,{'schema':SCHEMA,'mode':m['mode'],'vendor':vendor,'device_id':device_id,'config_sha256':m['config_sha256'],
                    'observations_sha256':m['observations_sha256'],'reviewed_at':m['reviewed_at'],'reviewer_id':m['reviewer_id'],
                    'actual_verdicts_unchanged':True,'evidence_truth_independently_verified':False,'results':out}

def write_packet(directory,text,vendor,device_id,kind='empty'):
    """Generate clearly marked hypothetical test attestations, never device evidence."""
    directory.mkdir(parents=True,exist_ok=True)
    prefix=J if vendor=='juniper' else F;observations=[]
    for i,r in RULES.items():
        if not i.startswith(prefix):continue
        facts={k:None for k in r['gates']+r['checks']+([r['app']] if 'app' in r else [])}
        if kind in ('positive','negative','partial','na'):
            for k in r['gates']:facts[k]=True
            if 'app' in r:facts[r['app']]=True
            for k in r['checks']:facts[k]=True
            if kind=='negative':facts[r['checks'][0]]=False
            if kind=='partial':facts[r['gates'][0]]=None
            if kind=='na' and 'app' in r:
                facts[r['app']]=False
                for k in r['checks']:facts[k]=None
        observations.append({'rule_id':i,'evidence_id':'lab-'+i.split('-')[-1],'artifact_sha256':None,'facts':facts})
    raw=(json.dumps({'schema':SCHEMA,'observations':observations},indent=2,ensure_ascii=False)+'\n').encode()
    (directory/'observations.json').write_bytes(raw)
    m={'schema':SCHEMA,'mode':'LAB_SYNTHETIC','vendor':vendor,'software_version':VERSIONS[vendor],'device_id':device_id,
       'config_sha256':digest(text),'collected_at':'2026-12-16T18:00:00Z','reviewed_at':'2026-12-16T18:01:00Z',
       'reviewer_id':'lab-synthetic','observations_file':'observations.json','observations_sha256':sha(raw)}
    (directory/'manifest.json').write_text(json.dumps(m,indent=2)+'\n')

def run(out):
    out.mkdir(parents=True,exist_ok=True)
    profiles=json.loads((ROOT/'profiles_mv06c.json').read_text());summary={};comparisons=[]
    def write(p,o):p.write_text(json.dumps(o,indent=2,ensure_ascii=False)+'\n')
    for name,p in sorted(profiles.items()):
        t=(ROOT/'samples_mv06c'/(name+'.txt')).read_text();q=p['enriched'];vendor=q['c']['vendor']
        baseline=c(t,q['cd'],q.get('b'),q.get('a'),q['c'])
        assert baseline[2]==json.loads((ROOT/'results_mv06c'/name/'enriched.json').read_text())
        dest=out/name;dest.mkdir(exist_ok=True)
        write(dest/'actual_static.json',baseline[2])
        counts=dict(Counter(r['verdict'] for r in baseline[2]))
        summary[name]={'actual_static':counts,'evidence_scenarios':{}}
        if 'noncompliant' in name:continue
        for kind in ('empty','positive','negative','partial','na'):
            directory=ROOT/'evidence_mv06d'/name/kind
            ir,d,rows,report=review(t,directory,'lab-'+name,q['cd'],q.get('b'),q.get('a'),q['c'])
            assert (ir,d,rows)==baseline
            write(dest/(kind+'_candidate.json'),report)
            summary[name]['evidence_scenarios'][kind]=dict(Counter(x['candidate_verdict'] for x in report['results']))
            for x in report['results']:comparisons.append({'sample':name,'scenario':kind,**{k:x[k] for k in ('id','static_verdict','candidate_verdict','candidate_reason','actual_audit_verdict','qualification')}})
    write(out/'summary.json',summary)
    with (out/'candidate_comparisons.csv').open('w',newline='',encoding='utf8') as f:
        w=csv.DictWriter(f,fieldnames=['sample','scenario','id','static_verdict','candidate_verdict','candidate_reason','actual_audit_verdict','qualification']);w.writeheader();w.writerows(comparisons)
    print(json.dumps(summary,indent=2))
def init_review(directory,text,device_id,reviewer_id):
    ir,d,rows=c(text);vendor=d['vendor'];version=ir['device'].get('software_version')
    if vendor not in VERSIONS or version!=VERSIONS[vendor]:raise ValueError('unsupported vendor/version')
    if not identifier(device_id) or not identifier(reviewer_id) or device_id.startswith('lab-') or reviewer_id.startswith('lab-'):raise ValueError('invalid real identifiers')
    directory=Path(directory)
    if directory.exists():raise ValueError('refusing to overwrite review directory')
    directory.mkdir(parents=True)
    temp=[]
    for i,r in RULES.items():
        if i.startswith(J if vendor=='juniper' else F):
            temp.append({'rule_id':i,'evidence_id':'review-'+i.split('-')[-1],'artifact_sha256':None,
                         'facts':{k:None for k in r['gates']+r['checks']+([r['app']] if 'app' in r else [])}})
    raw=(json.dumps({'schema':SCHEMA,'observations':temp},indent=2)+'\n').encode()
    (directory/'observations.json').write_bytes(raw)
    date=dt.datetime.now(dt.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
    m={'schema':SCHEMA,'mode':'REVIEWED_ATTESTATION','vendor':vendor,'software_version':version,'device_id':device_id,
       'config_sha256':digest(text),'collected_at':date,'reviewed_at':date,'reviewer_id':reviewer_id,
       'observations_file':'observations.json','observations_sha256':sha(raw)}
    (directory/'manifest.json').write_text(json.dumps(m,indent=2)+'\n')
def seal(directory,text,device_id):
    directory=Path(directory)
    if directory.is_symlink():raise ValueError('symlink evidence directory')
    raw,m=json_read(directory/'manifest.json')
    if m.get('mode')!='REVIEWED_ATTESTATION' or m.get('config_sha256')!=digest(text) or m.get('device_id')!=device_id or m.get('observations_file')!='observations.json':raise ValueError('invalid seal binding')
    raw,_=json_read(directory/'observations.json');m['observations_sha256']=sha(raw)
    # Validate proposed content before replacing manifest; restore on rejection.
    p=directory/'manifest.json';original=p.read_bytes()
    p.write_text(json.dumps(m,indent=2)+'\n')
    try:
        ir,d,rows=c(text)
        validate_package(directory,text,d['vendor'],ir['device'].get('software_version'),device_id)
    except Exception:
        p.write_bytes(original);raise
if __name__=='__main__':
    p=argparse.ArgumentParser();g=p.add_mutually_exclusive_group()
    g.add_argument('--init-review',action='store_true');g.add_argument('--seal-review',action='store_true');g.add_argument('--review',action='store_true')
    p.add_argument('--out',type=Path);p.add_argument('--config',type=Path);p.add_argument('--evidence',type=Path);p.add_argument('--device-id');p.add_argument('--reviewer-id')
    a=p.parse_args()
    if a.init_review or a.seal_review or a.review:
        if not a.config or not a.evidence or not a.device_id:p.error('--config, --evidence, --device-id required')
        text=a.config.read_text(encoding='utf-8-sig')
        if a.init_review:
            if not a.reviewer_id:p.error('--reviewer-id required')
            init_review(a.evidence,text,a.device_id,a.reviewer_id)
        elif a.seal_review:seal(a.evidence,text,a.device_id)
        else:
            if not a.out:p.error('--out required')
            _,_,_,r=review(text,a.evidence,a.device_id)
            a.out.mkdir(parents=True,exist_ok=True)
            (a.out/'review_candidate.json').write_text(json.dumps(r,indent=2,ensure_ascii=False)+'\n')
            print(json.dumps(r,indent=2,ensure_ascii=False))
    else:
        if not a.out:p.error('--out required')
        run(a.out)
