"""Facade commune FortiOS et Juniper."""

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
NATIVE = ROOT / "engines/multi"
DISPATCHER = ROOT / "engines/netaudit.py"


def audit_config(
    config,
    out,
    vendor,
    *,
    lab_fixture=None,
    evidence=None,
    device_id=None
):
    vendor = {
        "fortios": "fortinet",
        "fortinet": "fortinet",
        "juniper": "juniper"
    }.get(vendor)

    if vendor is None:
        raise ValueError("Constructeur non supporte")

    config = Path(config).resolve()
    out = Path(out).resolve()

    if not config.is_file():
        raise ValueError("Configuration introuvable")

    if out.exists():
        raise ValueError("Destination deja existante")

    if bool(evidence) != bool(device_id):
        raise ValueError(
            "Evidence et device_id requis ensemble"
        )

    cmd = [
        sys.executable,
        str(DISPATCHER),
        "config",
        str(config),
        "--vendor", vendor,
        "--out", str(out)
    ]

    if lab_fixture:
        cmd += ["--lab-fixture", lab_fixture]

    if evidence:
        evidence = Path(evidence).resolve()

        if not evidence.is_dir():
            raise ValueError("Dossier de preuves introuvable")

        cmd += [
            "--evidence", str(evidence),
            "--device-id", device_id
        ]

    return subprocess.call(
        cmd,
        cwd=ROOT,
        env={
            **os.environ,
            "PYTHONDONTWRITEBYTECODE": "1"
        }
    )
