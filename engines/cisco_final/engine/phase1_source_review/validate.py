import json,csv,pathlib,collections
p=pathlib.Path(__file__).resolve().parent
d=json.loads((p/'source_registry_90.json').read_text());r=d['controls'];a=[x for x in r if x['assessment']=='Automated'];m=[x for x in r if x['assessment']=='Manual']
assert len(r)==len({x['cis_id'] for x in r})==90
assert len(a)==87 and {x['cis_id'] for x in m}=={'3.1.2','3.2.1','3.2.2'}
assert all(x['audit'] and x['profile'] and not x['automatic_application'] and not x['approved_profiles'] for x in r)
assert all(x['prior_audit_match'] and x['prior_default_match'] for x in a)
assert sum(x['default_value'] is not None for x in a)==69
with (p/'source_matrix_90.csv').open(encoding='utf-8-sig') as f: assert [x['cis_id'] for x in csv.DictReader(f,delimiter=';')]==[x['cis_id'] for x in r]
print(json.dumps(d['counts'],indent=2));print('SOURCE CIS RECORDED — semantic and vendor scope review pending')
