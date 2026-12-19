"""Squid native audit entry point."""

from engines.proxy.audit import (
    audit_config as _audit_config,
)


def audit_config(
    config,
    out,
    *,
    scope="partial",
    profile="actual",
    root=None,
):
    return _audit_config(
        config,
        out,
        "squid",
        scope=scope,
        profile=profile,
        root=root,
    )
