"""NGINX native audit entry point."""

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
        "nginx",
        scope=scope,
        profile=profile,
        root=root,
    )
