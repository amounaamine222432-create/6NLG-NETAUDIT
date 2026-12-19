"""Acces commun aux parsers natifs FortiOS et Juniper."""

import sys
import json
import hashlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
NATIVE = ROOT / "engines/multi"

sys.path.insert(0, str(NATIVE))

from mv03 import detect, parse_f, parse_j


def parse_config(source, vendor):

    source = Path(source)
    raw = source.read_bytes()
    text = raw.decode("utf-8-sig")

    vendor = {
        "fortios": "fortinet",
        "fortinet": "fortinet",
        "juniper": "juniper"
    }[vendor]

    if detect(text) != vendor:
        raise ValueError("Constructeur incompatible")

    if vendor == "fortinet":
        records, issues, version = parse_f(text)
    else:
        records, issues = parse_j(text)
        version = None

    return {
        "schema": "6nlg-multivendor-parsing/1",
        "vendor": vendor,
        "source_sha256": hashlib.sha256(raw).hexdigest(),
        "text_sha256": hashlib.sha256(
            text.encode()
        ).hexdigest(),
        "software_version": version,
        "records": records,
        "issues": issues,
        "parsed_statements": len(records)
    }


def export_parsing(source, out, vendor):

    report = parse_config(source, vendor)

    out = Path(out)
    out.parent.mkdir(parents=True, exist_ok=True)

    with out.open("x", encoding="utf-8") as f:
        json.dump(
            report,
            f,
            ensure_ascii=False,
            indent=2,
            allow_nan=False
        )

    print("VENDOR :", report["vendor"])
    print("RECORDS :", report["parsed_statements"])
    print("ISSUES :", len(report["issues"]))
    print("OUTPUT :", out)

    return report
