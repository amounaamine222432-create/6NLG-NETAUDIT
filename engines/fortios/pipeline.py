"""Point d'acces au moteur FortiOS."""

from engines.multivendor.runner import audit_config


def audit(config, out, **options):
    return audit_config(
        config,
        out,
        "fortinet",
        **options
    )
