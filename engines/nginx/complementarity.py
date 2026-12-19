"""NGINX complementarity entry point."""

from engines.proxy.complementarity import review as _review


def review(config, out, *, root=None, confirm_lab=False):
    return _review(
        config,
        out,
        "nginx",
        root=root,
        confirm_lab=confirm_lab,
    )
