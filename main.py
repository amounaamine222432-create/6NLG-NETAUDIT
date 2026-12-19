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


    # Pipeline multivendor independant
    for name in ("parse", "normalize"):
        stage = s.add_parser(name)
        stage.add_argument("source", type=Path)
        stage.add_argument(
            "--vendor",
            choices=["cisco", "fortios", "fortinet", "juniper", "squid", "nginx"],
            required=True
        )
        stage.add_argument(
            "--out", type=Path, required=True
        )

        if name == "parse":
            stage.add_argument("--root", type=Path)
        else:
            stage.add_argument(
                "--proxy-version",
                choices=["v4", "v5"],
                default=None
            )

    a.add_argument("--root", type=Path)
    a.add_argument("--confirm-lab", action="store_true")

    comp = s.add_parser(
        "complementarity",
        help="Revue statique et LAB des proxies"
    )
    comp.add_argument("config", type=Path)
    comp.add_argument(
        "--vendor",
        choices=["squid", "nginx"],
        required=True
    )
    comp.add_argument("--out", type=Path, required=True)
    comp.add_argument("--root", type=Path)
    comp.add_argument("--confirm-lab", action="store_true")

    ir_audit = s.add_parser("audit-ir")
    ir_audit.add_argument("source", type=Path)
    ir_audit.add_argument(
        "--vendor",
        choices=["cisco"],
        required=True
    )
    ir_audit.add_argument(
        "--out", type=Path, required=True
    )
    ir_audit.add_argument(
        "--cis-mode",
        choices=["partial", "complete", "both"],
        default="partial"
    )
    ir_audit.add_argument(
        "--declare-complete", action="store_true"
    )
    ir_audit.add_argument(
        "--assume-ios15-defaults", action="store_true"
    )

    x = p.parse_args()


    # Complementarite proxy sans remplacement automatique
    if x.command == "complementarity":

        from engines.proxy.complementarity import review

        os.umask(0o077)

        try:
            review(
                x.config,
                x.out,
                x.vendor,
                root=x.root,
                confirm_lab=x.confirm_lab
            )

            return 0

        except (
            ValueError, OSError, RuntimeError,
            TypeError, KeyError, subprocess.TimeoutExpired
        ) as exc:
            p.error(str(exc))

    # Delegation NDTS centralisee
    if x.command in ("bundle", "topology"):

        from engines.cisco.ndts.runner import (
            run_bundle,
            run_topology
        )

        if x.command == "bundle":
            return run_bundle(
                x.root,
                x.case,
                x.as_of,
                x.out
            )

        out = (
            x.out.resolve()
            if x.out
            else ROOT / "outputs/topology"
        )

        return run_topology(
            out,
            reference_ir=x.reference_ir
        )



    # Execution des etapes independantes
    if x.command in ("parse", "normalize", "audit-ir"):

        source = x.source.resolve()
        out = x.out.resolve()

        if not source.is_file():
            p.error("Fichier source introuvable : " + str(source))

        if out.exists():
            p.error("Destination deja existante : " + str(out))

        stage_env = {
            **os.environ,
            "PYTHONDONTWRITEBYTECODE": "1"
        }

        if x.command in ("parse", "normalize"):

            if x.vendor in ("squid", "nginx"):

                os.umask(0o077)

                try:
                    if x.command == "parse":
                        from engines.proxy.parsing import export_parsing

                        export_parsing(
                            source,
                            x.vendor,
                            out,
                            root=x.root
                        )

                    else:
                        from engines.proxy.normalization import normalize_file

                        normalize_file(
                            source,
                            out,
                            x.vendor,
                            version=x.proxy_version or "v5"
                        )

                    return 0

                except (
                    ValueError, OSError, TypeError, KeyError
                ) as exc:
                    p.error(str(exc))

            if (
                x.command == "parse"
                and x.root is not None
            ):
                p.error("--root reserve au parsing proxy")

            if (
                x.command == "normalize"
                and x.proxy_version is not None
            ):
                p.error("--proxy-version reserve au proxy")

            if x.vendor != "cisco":
                import os as stage_os
                stage_os.umask(0o077)

                try:
                    if x.command == "parse":
                        from engines.multivendor.parsing import export_parsing

                        export_parsing(source, out, x.vendor)

                    else:
                        from engines.multivendor.normalization import normalize_file

                        normalize_file(source, out, x.vendor)

                    return 0

                except (ValueError, OSError, TypeError, KeyError) as exc:
                    p.error(str(exc))

            os.umask(0o077)
            try:
                if x.command == "parse":
                    from engines.cisco.parsing import parse_config
                    parse_config(source, out)
                else:
                    from engines.cisco.normalization import normalize_parsing
                    normalize_parsing(source, out)
                return 0
            except (ValueError, OSError, TypeError, KeyError) as exc:
                p.error(str(exc))

        if x.assume_ios15_defaults and not x.declare_complete:
            p.error("Les defaults exigent --declare-complete")

        from engines.cisco.audit import audit
        return audit(source, out, ir=True, mode=x.cis_mode,
                     declare_complete=x.declare_complete,
                     assume_ios15_defaults=x.assume_ios15_defaults,
                     env=stage_env)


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

        if x.vendor not in ("squid", "nginx"):
            if x.root is not None or (x.confirm_lab and x.vendor != "cisco"):
                p.error("Options root/confirm-lab reservees au proxy")

        if x.vendor in ("squid", "nginx"):

            if multi or cisco:
                p.error("Options Cisco/FortiOS/Juniper incompatibles")

            if x.profile == "lab" and not x.confirm_lab:
                p.error("Le profil LAB exige --confirm-lab")

            if x.confirm_lab and x.profile != "lab":
                p.error("--confirm-lab exige --profile lab")

            from engines.proxy.audit import audit_config

            os.umask(0o077)

            try:
                audit_config(
                    x.config,
                    x.out,
                    x.vendor,
                    scope=x.scope,
                    profile=x.profile,
                    root=x.root
                )

                return 0

            except (
                ValueError, OSError, RuntimeError,
                TypeError, KeyError, subprocess.TimeoutExpired
            ) as exc:
                p.error(str(exc))

        if x.vendor in ("fortios", "fortinet", "juniper"):

            if cisco:
                p.error("Options reservees a Cisco")

            if x.scope != "partial" or x.profile != "actual":
                p.error("Options scope/profile reservees au proxy")

            if bool(x.evidence) != bool(x.device_id):
                p.error("--evidence et --device-id requis ensemble")

            if x.vendor == "juniper":
                from engines.juniper.audit import audit
                from engines.juniper.complementarity import review
            else:
                from engines.fortios.audit import audit
                from engines.fortios.complementarity import review

            try:
                if x.evidence:
                    return review(
                        x.config,
                        x.out,
                        x.evidence,
                        x.device_id,
                        lab_fixture=x.lab_fixture
                    )

                return audit(
                    x.config,
                    x.out,
                    lab_fixture=x.lab_fixture
                )

            except (ValueError, OSError) as exc:
                p.error(str(exc))

        if multi:
            p.error("Preciser FortiOS ou Juniper")

        if x.vendor == "cisco":
            if x.lab_profile is not None and not x.confirm_lab:
                p.error("--lab-profile exige --confirm-lab")
            if x.confirm_lab and x.lab_profile is None:
                p.error("--confirm-lab exige --lab-profile")

        if cisco:

            if x.scope != "partial" or x.profile != "actual":
                p.error("Options scope/profile reservees au proxy")

            if not x.config.is_file():
                p.error("Configuration introuvable")

            if x.out.exists():
                p.error("Le dossier de sortie existe deja")

            if cisco:

                if x.vendor != "cisco":
                    p.error("Options reservees a Cisco")

                from engines.cisco.audit import audit
                from engines.cisco.complementarity import review

                options = dict(
                    mode=x.cis_mode,
                    declare_complete=x.declare_complete,
                    assume_ios15_defaults=x.assume_ios15_defaults,
                    operational=x.operational,
                    attestation=x.attestation,
                    defaults=x.defaults,
                    lab_profile=x.lab_profile,
                    env=env
                )
                for value in (x.operational, x.attestation, x.defaults, x.lab_profile):
                    if value is not None and not value.is_file():
                        p.error("Fichier introuvable : " + str(value))
                if any((x.operational, x.attestation, x.defaults, x.lab_profile)):
                    return review(x.config, x.out, confirm_lab=x.confirm_lab, **options)
                return audit(x.config, x.out, **options)


    if x.command == "audit" and x.vendor == "cisco":
        if x.scope != "partial" or x.profile != "actual":
            p.error("Options scope/profile reservees au proxy")
        from engines.cisco.audit import audit_default
        return audit_default(x.config, x.out, env=env)

    if x.command == "web":
        cmd = [str(ROOT/"web/launch_netaudit.py"), "--port", str(x.port)]
    else:
        if x.scope!="partial" or x.profile!="actual": p.error("Options scope/profile réservées au proxy; utiliser le CLI natif pour les autres modes.")
        cmd=[str(ROOT/"engines/netaudit.py"),"config",str(x.config.resolve()),"--vendor","fortinet" if x.vendor=="fortios" else x.vendor,"--out",str(x.out.resolve())]
    return subprocess.call([sys.executable,*cmd],cwd=ROOT,env=env)
if __name__=="__main__": raise SystemExit(main())
