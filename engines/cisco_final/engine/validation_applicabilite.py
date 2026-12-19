#!/usr/bin/env python3
"""Read-only applicability verification for an archived or fresh fusion campaign.
No new verdicts, no inferred physical inventory, no external truth claim.
"""
import argparse,csv,json,re,zipfile,hashlib,os
from collections import Counter
from pathlib import Path
from cisco_defaults.registry import Registry
from cisco_defaults.verdicts_final import run
from cisco_defaults.applicability_resolver import CONDITIONAL, resolve_all
from cisco_defaults.context import build_context

ROUTING={**{f'3.3.1.{i}':'eigrp' for i in range(1,10)},**{f'3.3.2.{i}':'ospf' for i in range(1,3)},**{f'3.3.3.{i}':'rip' for i in range(1,6)},'3.3.4.1':'bgp'}
# Independent lexical guard: conservative detection, not a complete IOS parser.
# Detect explicit process declarations and interface/protocol references, including
# unsupported syntax; a match is grounds for review, not automatic applicability.
PATTERNS={
 'eigrp':r'^(?:router\s+eigrp\b|ipv6\s+router\s+eigrp\b|ip\s+(?:authentication\s+(?:mode|key-chain)|hello-interval|hold-time|bandwidth-percent|summary-address)\s+eigrp\b|ipv6\s+eigrp\b)',
 'ospf':r'^(?:(?:ipv6\s+)?router\s+ospf\b|router\s+ospfv3\b|(?:ip|ipv6)\s+ospf\b|ospfv3\b)',
 'rip':r'^(?:(?:ipv6\s+)?router\s+rip\b|(?:ip|ipv6)\s+rip\b)',
 'bgp':r'^(?:router\s+bgp\b|router\s+bgp\s+|bgp\b|neighbor\s+\S+\s+(?:remote-as|peer-group|password|activate)\b)',
}
def raw_present(cfg,proto):
    return any(re.match(PATTERNS[proto],line.strip(),re.I) for line in cfg.splitlines())
def ir_present(ir,proto):
    rt=ir.get('routing') or {}
    return bool(rt.get(proto) or (proto=='eigrp' and rt.get('eigrp_interfaces')) or any(x.get('protocol')==proto for x in rt.get('interface_authentication') or []) or (proto=='ospf' and any(x.get('ospf_bindings') for x in ir.get('interfaces') or [])))
def check_na(row,report,ir,cfg):
    cid=row['cis_id']; status=row['conditional_status']; issues=[]
    if status!='NOT_APPLICABLE':return 'NOT_NA',issues
    if cid not in CONDITIONAL:issues.append('BASELINE_RULE_NA')
    # Campaign has no authenticated external attestations. Only conditional routing absence is allowed.
    if cid not in ROUTING:issues.append('NON_ROUTING_NA_WITHOUT_SCOPE_PROOF')
    else:
        proto=ROUTING[cid]
        if raw_present(cfg,proto):issues.append('PROTOCOL_SEEN_IN_RAW_CFG')
        if ir_present(ir,proto):issues.append('PROTOCOL_SEEN_IN_IR')
    if report.get('partial_config') is not False or report.get('completeness_declared') is not True:issues.append('COMPLETENESS_NOT_DECLARED')
    if row.get('status')!='UNKNOWN' or row.get('applicability')!='UNDETERMINED' or row.get('conditional_only') is not True:issues.append('INCONSISTENT_STRICT_CONDITIONAL_STATUS')
    if not row.get('conditional_source'):issues.append('NO_SOURCE')
    required={'running-config déclaré complet','couverture du parsing et de l’IR supposée exhaustive','inventaire des protocoles exhaustif'}
    if not required.issubset(row.get('assumptions') or []):issues.append('MISSING_ASSUMPTIONS')
    return ('REVIEW_REQUIRED' if issues else 'CONDITIONAL_NA'),issues

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--campaign',type=Path,required=True);p.add_argument('--out',type=Path,required=True);a=p.parse_args(argv)
    z=zipfile.ZipFile(a.campaign) if a.campaign.is_file() else None
    if z:
        names=z.namelist(); files=[n for n in names if n.endswith('/reference_audit.json')];prefixes=[n.rsplit('/',1)[0] for n in files]
        def exists(n):return n in names
        def read(n):return z.read(n).decode('utf-8-sig')
    else:
        prefixes=[str(n.parent.relative_to(a.campaign)) for n in sorted(a.campaign.glob('*/reference_audit.json'))]
        def exists(n):return (a.campaign/n).is_file()
        def read(n):return (a.campaign/n).read_text(encoding='utf-8-sig')
    if not prefixes or len(prefixes)!=len(set(prefixes)):raise ValueError('Missing or duplicate campaign cases')
    ids=set(Registry().ids());assert len(ids)==87
    os.umask(0o077);a.out.mkdir(parents=True,exist_ok=False); records=[]; reports=[]; failures=[]
    for prefix in sorted(prefixes):
        case=prefix.split('/')[-1]
        for stage in ('reference','initial','merged'):
            key=prefix+'/'+stage+'_audit.json'
            if not exists(key):continue
            cfgname={'reference':'reference.cfg','initial':'initial.cfg','merged':'merged.cfg'}[stage]
            report=json.loads(read(key));ir=json.loads(read(prefix+'/'+stage+'_ir.json'));cfg=read(prefix+'/'+cfgname)
            controls=report['controls']
            if len(controls)!=87 or {r['cis_id'] for r in controls}!=ids:raise ValueError('Control coverage mismatch '+key)
            actual=run(ir,partial_config=report['partial_config'],declare_complete=report['completeness_declared'],assume_ios15_defaults=report['ios15_defaults_assumed'])
            equal=actual==report
            # Also evaluate the same IR in partial mode: absence alone must never introduce N/A.
            partial=run(ir,partial_config=True); partial_na=sum(x['conditional_status']=='NOT_APPLICABLE' for x in partial['controls'])
            reports.append({'case':case,'stage':stage,'exact_replay':equal,'partial_na':partial_na,'controls':87})
            if not equal or partial_na:failures.append({'case':case,'stage':stage,'issue':'REPLAY_MISMATCH_OR_PARTIAL_NA'})
            for row in controls:
                cid=row['cis_id'];label,issues=check_na(row,report,ir,cfg)
                if issues:failures.append({'case':case,'stage':stage,'cis_id':cid,'issues':issues})
                records.append({'case':case,'stage':stage,'cis_id':cid,'strict':row['status'],'conditional':row['conditional_status'],'observed_applicability':row['applicability'],'conditional_applicability':('NOT_APPLICABLE_UNDER_ASSUMPTIONS' if label=='CONDITIONAL_NA' else 'REVIEW_REQUIRED' if label=='REVIEW_REQUIRED' else 'NOT_EVALUATED_BY_NA_CHECK'), 'na_check':label,'issues':'|'.join(issues),'completeness_declared':report['completeness_declared'],'completeness_verified':report.get('completeness_verified'),'protocol':ROUTING.get(cid),'source':row.get('conditional_source'),'assumptions':json.dumps(row.get('assumptions'),ensure_ascii=False)})
    # 87-rule scope matrix; this is the implemented policy inventory, not independent CIS interpretation.
    matrix=[{'cis_id':cid,'policy':'CONDITIONAL_ROUTING_ABSENCE' if cid in ROUTING else 'EXTERNAL_SCOPE_EVIDENCE_REQUIRED' if cid in CONDITIONAL else 'BASELINE_NO_EXCEPTION_IMPLEMENTED'} for cid in sorted(ids)]
    def dumpcsv(name,rows):
        with (a.out/name).open('w',encoding='utf-8-sig',newline='') as f:
            w=csv.DictWriter(f,fieldnames=list(rows[0]));w.writeheader();w.writerows(rows)
    dumpcsv('applicability_87.csv',matrix);dumpcsv('all_controls.csv',records);dumpcsv('replay.csv',reports)
    na=[x for x in records if x['conditional']=='NOT_APPLICABLE'];dumpcsv('na_details.csv',na) if na else None
    summary={'cases':len(prefixes),'reports':len(reports),'exact_replays':sum(x['exact_replay'] for x in reports),'control_checks':len(records),'partial_mode_na':sum(x['partial_na'] for x in reports),'na_by_stage':dict(Counter(x['stage'] for x in na)),'na_supported_under_assumptions_by_stage':dict(Counter(x['stage'] for x in na if x['na_check']=='CONDITIONAL_NA')),'na_issues':sum(x['na_check']=='REVIEW_REQUIRED' for x in na),'policy_counts':dict(Counter(x['policy'] for x in matrix)),'failures':failures,'limitations':['All checks cover the available corpus, not universal IOS syntax.','Same-engine replay is reproducibility, not independent correctness.','Raw scanner is a conservative guard, not an exhaustive parser.','Completeness is declared, never independently verified.','No verdict or original applicability field modified.']}
    (a.out/'summary.json').write_text(json.dumps(summary,indent=2,ensure_ascii=False)+'\n');print(json.dumps(summary,indent=2,ensure_ascii=False))
    if z:z.close()
    return 1 if failures else 0
if __name__=='__main__':raise SystemExit(main())
