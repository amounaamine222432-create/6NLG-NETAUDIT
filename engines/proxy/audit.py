"""Shared native proxy audit orchestration."""

import json
import os
import subprocess
import sys

from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

WORKER = ROOT / "web" / "netaudit_proxy" / "worker.py"

VENDORS = {"squid", "nginx"}
SCOPES = {"partial", "complete"}
PROFILES = {"actual", "lab"}

EXPECTED_CONTROLS = {
    "squid": 20,
    "nginx": 46,
}

STATUSES = {
    "PASS", "FAIL", "UNKNOWN", "N/A", "MANUAL"
}


def validate_report(report, vendor, scope, profile):
    meta = report["meta"]
    audit = report["audit"]
    rows = audit["results"]

    expected = EXPECTED_CONTROLS[vendor]

    if meta["vendor"] != vendor:
        raise ValueError("Report vendor mismatch")

    if meta["scope_declared"] != scope:
        raise ValueError("Report scope mismatch")

    if meta["profile"] != profile:
        raise ValueError("Report profile mismatch")

    if len(rows) != expected:
        raise ValueError("Unexpected control count")

    if len({r["id"] for r in rows}) != expected:
        raise ValueError("Duplicate control IDs")

    if any(r["status"] not in STATUSES for r in rows):
        raise ValueError("Invalid verdict")

    calculated = {
        status: sum(
            r["status"] == status for r in rows
        )
        for status in STATUSES
    }

    if calculated != audit["counts"]:
        raise ValueError("Inconsistent verdict counts")

    if meta["completeness_verified"] is not False:
        raise ValueError("Unexpected completeness verification")

    if meta["native_validation"] != "NOT_RUN":
        raise ValueError("Unexpected native validation")

    if meta["runtime_validation"] != "NOT_RUN":
        raise ValueError("Unexpected runtime validation")

    if not report["stages"]["normalization"]["preserved"]:
        raise ValueError("Directive preservation failure")

    return report


def audit_config(
    config,
    out,
    vendor,
    *,
    scope="partial",
    profile="actual",
    root=None,
):
    if vendor not in VENDORS:
        raise ValueError("Unsupported proxy vendor")

    if scope not in SCOPES:
        raise ValueError("Unsupported audit scope")

    if profile not in PROFILES:
        raise ValueError("Unsupported audit profile")

    config = Path(config).resolve(strict=True)

    if not config.is_file():
        raise ValueError("Configuration must be a file")

    root = Path(root or config.parent).resolve(strict=True)

    if not root.is_dir():
        raise ValueError("Invalid configuration root")

    if not config.is_relative_to(root):
        raise ValueError("Configuration outside allowed root")

    if not WORKER.is_file():
        raise FileNotFoundError(WORKER)

    out = Path(out).resolve()
    out.mkdir(
        mode=0o700,
        parents=True,
        exist_ok=False,
    )

    destination = out / "audit.json"

    # Pre-create a private output file.
    fd = os.open(
        destination,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL,
        0o600,
    )
    os.close(fd)

    command = [
        sys.executable,
        str(WORKER),
        "--root", str(root),
        "--entry", str(config),
        "--vendor", vendor,
        "--scope", scope,
        "--profile", profile,
        "--out", str(destination),
    ]

    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"

    try:
        completed = subprocess.run(
            command,
            cwd=ROOT,
            env=env,
            capture_output=True,
            text=True,
            timeout=90,
            check=False,
        )

        if completed.returncode != 0:
            raise RuntimeError(
                f"Native proxy worker failed "
                f"(exit={completed.returncode})"
            )

        report = json.loads(
            destination.read_text(encoding="utf-8")
        )

        return validate_report(
            report, vendor, scope, profile
        )

    except Exception:
        destination.unlink(missing_ok=True)
        raise
