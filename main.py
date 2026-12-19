"""Point d'entrée local 6NLG; délégation aux moteurs natifs."""
import argparse, os, subprocess, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parent
def main():
    p = argparse.ArgumentParser()
    s = p.add_subparsers(dest="command", required=True)
    w = s.add_parser("web"); w.add_argument("--port", type=int, default=5050)
    a = s.add_parser("audit"); a.add_argument("config", type=Path)
    a.add_argument("--vendor", choices=["auto","cisco","fortios","fortinet","juniper","squid","nginx"], default="auto")
    a.add_argument("--out", type=Path, required=True)
    a.add_argument("--scope", choices=["partial","complete"], default="partial")
    a.add_argument("--profile", choices=["actual","lab"], default="actual")

    # Complementarite multiconstructeur
    a.add_argument("--evidence", type=Path)
    a.add_argument("--device-id")
    a.add_argument("--lab-fixture")

    # Complementarite Cisco native
    a.add_argument("--operational", type=Path)
    a.add_argument("--attestation", type=Path)
    a.add_argument("--defaults", type=Path)
    a.add_argument("--lab-profile", type=Path)
    a.add_argument("--declare-complete", action="store_true")
    a.add_argument("--assume-ios15-defaults", action="store_true")
    a.add_argument("--cis-mode",
                   choices=["partial", "complete", "both"],
                   default="partial")

    b = s.add_parser("bundle"); b.add_argument("--root", type=Path, required=True); b.add_argument("--case", required=True); b.add_argument("--as-of", required=True); b.add_argument("--out", type=Path, required=True)
    t = s.add_parser(
        "topology",
        help="Qualification topologique Cisco CIS/NDTS LAB"
    )

    modes = t.add_mutually_exclusive_group()
    modes.add_argument("--full", action="store_true")
    modes.add_argument("--reference-ir", action="store_true")

    t.add_argument("--out", type=Path)

    x = p.parse_args()
    env = dict(os.environ, NETAUDIT_MV08_CLI=str(ROOT/"engines/netaudit.py"), PYTHONDONTWRITEBYTECODE="1")

    if x.command == "audit":

        multi = any([
            x.evidence,
            x.device_id,
            x.lab_fixture
        ])

        cisco = any([
            x.operational,
            x.attestation,
            x.defaults,
            x.lab_profile,
            x.declare_complete,
            x.assume_ios15_defaults,
            x.cis_mode != "partial"
        ])

        if multi or cisco:

            if x.scope != "partial" or x.profile != "actual":
                p.error("Options scope/profile reservees au proxy")

            if not x.config.is_file():
                p.error("Configuration introuvable")

            if x.out.exists():
                p.error("Le dossier de sortie existe deja")

            if multi and cisco:
                p.error("Options Cisco et MV06D incompatibles")

            if multi:

                if x.vendor not in (
                    "fortios", "fortinet", "juniper"
                ):
                    p.error("Preciser FortiOS ou Juniper")

                if bool(x.evidence) != bool(x.device_id):
                    p.error("--evidence et --device-id requis ensemble")

                if x.evidence and not x.evidence.is_dir():
                    p.error("Dossier de preuves introuvable")

                vendor = (
                    "fortinet"
                    if x.vendor == "fortios"
                    else x.vendor
                )

                cmd = [
                    str(ROOT / "engines/netaudit.py"),
                    "config",
                    str(x.config.resolve()),
                    "--vendor", vendor,
                    "--out", str(x.out.resolve())
                ]

                if x.evidence:
                    cmd += [
                        "--evidence", str(x.evidence.resolve()),
                        "--device-id", x.device_id
                    ]

                if x.lab_fixture:
                    cmd += ["--lab-fixture", x.lab_fixture]

                return subprocess.call(
                    [sys.executable, *cmd],
                    cwd=ROOT,
                    env=env
                )

            if cisco:

                if x.vendor != "cisco":
                    p.error("Options reservees a Cisco")

                engine = ROOT / "engines/cisco_final/engine"

                cmd = [
                    str(engine / "audit_cli.py"),
                    "--config", str(x.config.resolve()),
                    "--mode", x.cis_mode,
                    "--out", str(x.out.resolve())
                ]

                for flag, value in (
                    ("--operational", x.operational),
                    ("--attestation", x.attestation),
                    ("--defaults", x.defaults),
                    ("--lab-profile", x.lab_profile)
                ):
                    if value:
                        if not value.is_file():
                            p.error("Fichier introuvable : " + str(value))
                        cmd += [flag, str(value.resolve())]

                if x.declare_complete:
                    cmd.append("--declare-complete")

                if x.assume_ios15_defaults:
                    cmd.append("--assume-ios15-defaults")

                return subprocess.call(
                    [sys.executable, *cmd],
                    cwd=engine,
                    env=env
                )

    if x.command == "topology":

        launcher = ROOT / "topology_replay_v1/run_final.sh"

        if not launcher.is_file():
            p.error("Module topologique introuvable")

        results = (
            x.out.resolve()
            if x.out
            else ROOT / "outputs/topology"
        )

        results.mkdir(parents=True, exist_ok=True)

        env["NETAUDIT_PYTHON"] = sys.executable
        env["NETAUDIT_RESULTS_DIR"] = str(results)
        env["NETAUDIT_EXPORT_DIR"] = str(results)

        mode = (
            "--reference-ir"
            if x.reference_ir
            else "--full"
        )

        return subprocess.call(
            [
                "bash",
                str(launcher),
                str(ROOT / "engines"),
                mode
            ],
            cwd=ROOT,
            env=env
        )

    if x.command == "web":
        cmd = [str(ROOT/"web/launch_netaudit.py"), "--port", str(x.port)]
    elif x.command == "bundle":
        joint = ROOT/"engines/cisco/joint/engines"
        missing = [n for n in ("cis_qualification.zip","ndts_qualification.zip") if not (joint/n).is_file()]
        if missing: p.error("Archives NDTS manquantes : "+", ".join(missing))
        cmd = [str(ROOT/"engines/netaudit.py"), "bundle", "--root", str(x.root.resolve()), "--case", x.case, "--as-of", x.as_of, "--out", str(x.out.resolve())]
    elif x.vendor in ("squid","nginx"):
        src=x.config.resolve()
        if not src.is_file(): p.error("Configuration introuvable")
        out=x.out.resolve(); out.mkdir(parents=True, exist_ok=False)
        cmd=[str(ROOT/"web/netaudit_proxy/worker.py"),"--root",str(src.parent),"--entry",str(src),"--vendor",x.vendor,"--scope",x.scope,"--profile",x.profile,"--out",str(out/"audit.json")]
    else:
        if x.scope!="partial" or x.profile!="actual": p.error("Options scope/profile réservées au proxy; utiliser le CLI natif pour les autres modes.")
        cmd=[str(ROOT/"engines/netaudit.py"),"config",str(x.config.resolve()),"--vendor","fortinet" if x.vendor=="fortios" else x.vendor,"--out",str(x.out.resolve())]
    return subprocess.call([sys.executable,*cmd],cwd=ROOT,env=env)
if __name__=="__main__": raise SystemExit(main())
