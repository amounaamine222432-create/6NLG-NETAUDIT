import json
from pathlib import Path
d=json.loads((Path(__file__).parent/'decisions_87.json').read_text())
r=d['controls']
assert len(r)==len({x['cis_id'] for x in r})==87
assert len(d['manual_ids'])==3 and not set(d['manual_ids']) & {x['cis_id'] for x in r}
assert all(not x['automatic_application'] and not x['approved_profiles'] and all(x[k] for k in ('pass_condition','fail_condition','unknown_condition','na_condition','scope')) for x in r)
print(json.dumps({'automated':len(r),'manual':len(d['manual_ids']),'vendor_sources_consulted':sum(bool(x['vendor_url']) for x in r),'vendor_not_checked':sum(not x['vendor_url'] for x in r),'approved_profiles':0,'semantic_approved':0},indent=2))
print('STRUCTURE OK — proposals only')
