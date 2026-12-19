"""Facade NDTS : delegation aux moteurs natifs qualifies."""

import argparse
import os
import subprocess
import sys
from pathlib import Path

from .paths import (
    ROOT,
    ENGINES,
    NATIVE_DISPATCHER,
    TOPOLOGY_ENTRY,
    validate_paths
)


def run_bundle(root, case, as_of, out):

    validate_paths()

    cmd = [
        sys.executable,
        str(NATIVE_DISPATCHER),
        "bundle",
        "--root", str(Path(root).resolve()),
        "--case", case,
        "--as-of", as_of,
        "--out", str(Path(out).resolve()),
        "--cis-python", sys.executable
    ]

    return subprocess.call(
        cmd,
        cwd=ROOT,
        env={
            **os.environ,
            "PYTHONDONTWRITEBYTECODE": "1"
        }
    )


def run_topology(out, reference_ir=False):

    validate_paths()

    out = Path(out).resolve()
    out.mkdir(parents=True, exist_ok=True)

    env = {
        **os.environ,
        "NETAUDIT_PYTHON": sys.executable,
        "NETAUDIT_RESULTS_DIR": str(out),
        "NETAUDIT_EXPORT_DIR": str(out),
        "PYTHONDONTWRITEBYTECODE": "1"
    }

    mode = (
        "--reference-ir"
        if reference_ir
        else "--full"
    )

    return subprocess.call(
        [
            "bash",
            str(TOPOLOGY_ENTRY),
            str(ENGINES),
            mode
        ],
        cwd=ROOT,
        env=env
    )


def main():

    parser = argparse.ArgumentParser(
        description="Acces aux moteurs Cisco NDTS et CIS/NDTS"
    )

    sub = parser.add_subparsers(
        dest="command",
        required=True
    )

    sub.add_parser("check")

    bundle = sub.add_parser("bundle")
    bundle.add_argument("--root", type=Path, required=True)
    bundle.add_argument("--case", required=True)
    bundle.add_argument("--as-of", required=True)
    bundle.add_argument("--out", type=Path, required=True)

    topology = sub.add_parser("topology")
    topology.add_argument("--out", type=Path, required=True)
    topology.add_argument(
        "--reference-ir",
        action="store_true"
    )

    args = parser.parse_args()

    if args.command == "check":

        for path in validate_paths():
            print("OK :", path.relative_to(ROOT))

        return 0

    if args.command == "bundle":

        return run_bundle(
            args.root,
            args.case,
            args.as_of,
            args.out
        )

    return run_topology(
        args.out,
        args.reference_ir
    )


if __name__ == "__main__":
    raise SystemExit(main())
