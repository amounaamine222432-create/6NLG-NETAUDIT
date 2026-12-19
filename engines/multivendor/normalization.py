"""Normalisation FortiOS et Juniper depuis parsing.json."""

import json
import re
from pathlib import Path
from types import FunctionType

from engines.multivendor import parsing

import mv03


def restore(report, vendor):

    if report["schema"] != "6nlg-multivendor-parsing/1":
        raise ValueError("Schema de parsing incompatible")

    if report["vendor"] != vendor:
        raise ValueError("Constructeur incompatible")

    records = report["records"]
    issues = [tuple(x) for x in report["issues"]]

    if len(records) != report["parsed_statements"]:
        raise ValueError("Nombre de records incoherent")

    if not re.fullmatch(
        r"[a-f0-9]{64}", report["text_sha256"]
    ):
        raise ValueError("SHA256 invalide")

    if vendor == "fortinet":

        restored = [
            (
                n,
                tuple(tuple(x) for x in path),
                action,
                key,
                list(values)
            )
            for n, path, action, key, values in records
        ]

        return (
            restored,
            issues,
            report["software_version"]
        )

    if vendor == "juniper":

        restored = [
            (n, list(tokens))
            for n, tokens in records
        ]

        return restored, issues

    raise ValueError("Constructeur non supporte")


def normalize(report, vendor):

    vendor = {
        "fortios": "fortinet",
        "fortinet": "fortinet",
        "juniper": "juniper"
    }[vendor]

    parsed = restore(report, vendor)

    native = (
        mv03.fortinet
        if vendor == "fortinet"
        else mv03.juniper
    )

    parser_name = (
        "parse_f"
        if vendor == "fortinet"
        else "parse_j"
    )

    # Contexte prive : aucun changement global de mv03.
    namespace = dict(native.__globals__)

    namespace[parser_name] = lambda text: parsed

    mapper_function = FunctionType(
        native.__code__,
        namespace,
        native.__name__,
        native.__defaults__,
        native.__closure__
    )

    mapper, issues, unmapped, count = mapper_function("")

    blocking = {
        "UNCLOSED_BLOCK",
        "UNSUPPORTED_OR_UNBALANCED",
        "TOKENIZATION"
    }

    if any(reason in blocking for _, reason in issues):
        raise ValueError(
            "Structure de configuration non qualifiee"
        )

    ir = mapper.finish()

    diagnostics = {
        "vendor": vendor,
        "source_sha256": report["text_sha256"],
        "parsed_statements": count,
        "mapped_field_paths": len(mapper.refs),
        "mapped_line_numbers": sorted({
            n
            for ns in mapper.refs.values()
            for n in ns
        }),
        "field_sources": mapper.refs,
        "parse_issues": issues + mapper.issues,
        "unmapped_statements": unmapped,
        "completeness": "NOT_ATTESTED",
        "audit_ready": False,
        "operational_evidence": False,
        "absence_inference": False,
        "status": "PARTIAL_MAPPING"
    }

    return ir, diagnostics


def normalize_file(source, out, vendor):

    source = Path(source)
    out = Path(out)

    report = json.loads(
        source.read_text(encoding="utf-8")
    )

    ir, diagnostics = normalize(report, vendor)

    out.mkdir(parents=True, exist_ok=False, mode=0o700)

    for name, data in (
        ("ir.json", ir),
        ("diagnostics.json", diagnostics)
    ):
        target = out / name

        with target.open("x", encoding="utf-8") as f:
            json.dump(
                data,
                f,
                ensure_ascii=False,
                indent=2,
                allow_nan=False
            )

        target.chmod(0o600)

    return ir, diagnostics
