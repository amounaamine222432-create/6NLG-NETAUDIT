import argparse, json
from .registry import Registry
p=argparse.ArgumentParser(); p.add_argument('--rule'); a=p.parse_args(); r=Registry()
print(json.dumps(r.get(a.rule) if a.rule else {'controls':len(r),'automatic_application_authorized':0,'mode':'OBSERVATION_ONLY'},ensure_ascii=False,indent=2))
