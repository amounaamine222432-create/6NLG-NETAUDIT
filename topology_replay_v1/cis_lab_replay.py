"""Rejeu historique CIS réservé aux profils LAB synthétiques."""

import argparse
import json
import sys

from pathlib import Path
from datetime import datetime, timedelta


def main():

    parser = argparse.ArgumentParser()

    parser.add_argument("--engine", type=Path, required=True)
    parser.add_argument("--ir", type=Path, required=True)
    parser.add_argument("--lab-profile", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)

    args = parser.parse_args()

    sys.path.insert(0, str(args.engine.resolve()))

    from cisco_defaults.verdicts_final import run
    from cisco_defaults.lab_scope import apply
    from cisco_defaults.integration_contract import prepare_snapshot

    ir = json.loads(args.ir.read_text())

    profile = json.loads(args.lab_profile.read_text())

    if profile.get("synthetic") is not True:
        raise ValueError("Rejeu historique reserve au LAB")

    collected = datetime.fromisoformat(
        profile["operational"]["collected_at"]
    )

    if collected.utcoffset() is None:
        raise ValueError("Date de collecte sans fuseau horaire")

    historical = collected + timedelta(minutes=1)

    doc = prepare_snapshot(ir)

    base = run(
        doc,
        partial_config=False,
        declare_complete=True,
        assume_ios15_defaults=True,
        now=historical
    )

    def historical_run(*args, **kwargs):
        kwargs["now"] = historical
        return run(*args, **kwargs)

    report = apply(
        doc,
        base,
        profile,
        historical_run
    )

    args.out.mkdir(parents=True, exist_ok=False)

    (args.out / "complete.json").write_text(
        json.dumps(
            report,
            ensure_ascii=False,
            indent=2
        ) + "\n"
    )

    metadata = {
        "mode": "SYNTHETIC_LAB_HISTORICAL_REPLAY",
        "collected_at": collected.isoformat(),
        "evaluated_at": historical.isoformat(),
        "production_compliance": False,
        "profile": str(args.lab_profile)
    }

    (args.out / "replay_metadata.json").write_text(
        json.dumps(metadata, indent=2) + "\n"
    )

    print(json.dumps(metadata, indent=2))


if __name__ == "__main__":
    main()
