"""Read-only documentary registry. No audit verdict changes."""
import json
from pathlib import Path
from copy import deepcopy

class Registry:
    def __init__(self, path=None):
        data = json.loads(Path(path or Path(__file__).with_name('ios15_defaults.json')).read_text(encoding='utf-8'))
        if data['schema_version'] != 1 or data['mode'] != 'OBSERVATION_ONLY':
            raise ValueError('Unsupported registry mode')
        rows = data['controls']
        self._rows = {r['cis_id']: r for r in rows}
        if len(rows) != 87 or len(self._rows) != 87:
            raise ValueError('Expected 87 unique controls')
        for r in rows:
            if r['automatic_application'] is not False or set(r['verdicts']) != {'PASS','FAIL','UNKNOWN','NOT_APPLICABLE'}:
                raise ValueError('Unsafe or incomplete record: '+r['cis_id'])
    def get(self, cis_id):
        return deepcopy(self._rows[cis_id])
    def ids(self):
        return tuple(self._rows)
    def __len__(self):
        return len(self._rows)
