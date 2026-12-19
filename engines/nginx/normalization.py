"""NGINX native normalization entry point."""

from engines.proxy.normalization import (
    normalize as _normalize,
    normalize_file as _normalize_file,
)


def normalize(parsing, version="v5"):
    return _normalize(parsing, "nginx", version)


def normalize_file(source, output, version="v5"):
    return _normalize_file(
        source, output, "nginx", version
    )
