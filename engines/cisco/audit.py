"""Point d'entrée du moteur d'audit CIS Cisco IOS."""

import os
import subprocess
import sys
from pathlib import Path

NATIVE = (
    Path(__file__).resolve().parents[1]
    / "cisco_final" / "engine"
)

def audit(source, out, *, ir=False, mode="partial",
          declare_complete=False,
          assume_ios15_defaults=False,
          operational=None, attestation=None,
          defaults=None, lab_profile=None, env=None):

    cmd = [
        sys.executable,
        str(NATIVE / "audit_cli.py"),
        "--ir" if ir else "--config",
        str(Path(source).resolve()),
        "--out", str(Path(out).resolve()),
        "--mode", mode
    ]

    if declare_complete:
        cmd.append("--declare-complete")

    if assume_ios15_defaults:
        cmd.append("--assume-ios15-defaults")

    for flag, value in (
        ("--operational", operational),
        ("--attestation", attestation),
        ("--defaults", defaults),
        ("--lab-profile", lab_profile),
    ):
        if value is not None:
            cmd.extend([flag, str(Path(value).resolve())])

    return subprocess.call(cmd, cwd=NATIVE, env={**(os.environ if env is None else env), "PYTHONDONTWRITEBYTECODE": "1", "PYTHONPATH": str(NATIVE)})

def audit_default(source, out, *, env=None):
    """Conserve le contrat historique du dispatcher multivendor."""
    root = NATIVE.parents[2]
    return subprocess.call(
        [sys.executable, str(root / "engines/netaudit.py"), "config",
         str(Path(source).resolve()), "--vendor", "cisco",
         "--out", str(Path(out).resolve())],
        cwd=root, env=env)
