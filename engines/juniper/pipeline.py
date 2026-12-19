"""Point d'acces au moteur Juniper."""

from engines.multivendor.runner import audit_config


def audit(config, out, **options):
    return audit_config(
        config,
        out,
        "juniper",
        **options
    )
