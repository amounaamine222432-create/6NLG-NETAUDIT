"""Pipeline Cisco independant utilisant les moteurs natifs."""

import argparse
import dataclasses
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
NATIVE = ROOT / "engines/cisco_final/engine"

sys.path.insert(0, str(NATIVE))

from parser.run_ttp import extract
from parser.inventory import Node
from parser.platform import unsupported_platform
from normalizer.engine import normalize_captures
from normalizer.serialization import to_dict


def encode(value):
    if dataclasses.is_dataclass(value):
        return dataclasses.asdict(value)

    if isinstance(value, set):
        return sorted(value)

    if hasattr(value, "value"):
        return value.value

    raise TypeError(type(value).__name__)


def write_json(target, data):
    target = Path(target)
    target.parent.mkdir(parents=True, exist_ok=True)

    with target.open("x", encoding="utf-8") as f:
        json.dump(
            data,
            f,
            default=encode,
            ensure_ascii=False,
            indent=2,
            allow_nan=False
        )


def parse_config(source, out):

    text = Path(source).read_text(
        encoding="utf-8-sig"
    )

    if unsupported_platform(text):
        raise ValueError("Plateforme Cisco non supportee")

    raw = extract(text)

    write_json(out, raw)

    print("PARSING : PASS")
    print("Nodes :", len(raw["nodes"]))
    print("Records :", len(raw["records"]))
    print("Ambiguous :", len(raw["ambiguous_lines"]))
    print("Output :", out)


def restore_parsing(source):

    raw = json.loads(
        Path(source).read_text(encoding="utf-8")
    )

    required = {
        "nodes",
        "records",
        "official",
        "ambiguous_lines"
    }

    if set(raw) != required:
        raise ValueError("Structure parsing invalide")

    raw["nodes"] = {
        int(k): Node(**v)
        for k, v in raw["nodes"].items()
    }

    raw["records"] = {
        int(k): v
        for k, v in raw["records"].items()
    }

    raw["ambiguous_lines"] = set(
        raw["ambiguous_lines"]
    )

    for key, node in raw["nodes"].items():

        if key != node.line:
            raise ValueError("Identifiant Node incoherent")

        if node.root not in raw["nodes"]:
            raise ValueError("Racine Node absente")

        if (
            node.parent is not None
            and node.parent not in raw["nodes"]
        ):
            raise ValueError("Parent Node absent")

    for key, record in raw["records"].items():

        if key not in raw["nodes"]:
            raise ValueError("Record sans Node")

        if record["source_line"] != key:
            raise ValueError("Source record incoherente")

        if record["root_line"] != raw["nodes"][key].root:
            raise ValueError("Racine record incoherente")

    return raw


def normalize_parsing(source, out):

    raw = restore_parsing(source)

    model = normalize_captures(
        raw,
        os_family="ios"
    )

    ir = to_dict(model)

    write_json(out, ir)

    print("NORMALISATION : PASS")
    print("Output :", out)


def main():

    p = argparse.ArgumentParser()

    sub = p.add_subparsers(
        dest="command",
        required=True
    )

    for name in ("parse", "normalize"):

        cmd = sub.add_parser(name)

        cmd.add_argument(
            "source",
            type=Path
        )

        cmd.add_argument(
            "--out",
            type=Path,
            required=True
        )

    args = p.parse_args()

    if args.command == "parse":
        parse_config(args.source, args.out)

    else:
        normalize_parsing(args.source, args.out)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
