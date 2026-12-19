import json,sys,dataclasses
from pathlib import Path
from parser.run_ttp import extract
from normalizer.engine import normalize_captures
from normalizer.serialization import to_dict
src,out=map(Path,sys.argv[1:]);raw=extract(src.read_text(encoding='utf-8-sig'))
def encode(x):
 if dataclasses.is_dataclass(x):return dataclasses.asdict(x)
 if isinstance(x,set):return sorted(x)
 if hasattr(x,'value'):return x.value
 raise TypeError(type(x).__name__)
(out/'parsing.json').write_text(json.dumps(raw,default=encode,ensure_ascii=False,indent=2))
(out/'ir.json').write_text(json.dumps(to_dict(normalize_captures(raw,os_family='ios')),ensure_ascii=False,indent=2))
