"""Squid parsing entry point."""

from engines.proxy.parsing import (
    parse_text as _parse_text,
    parse_config as _parse_config,
    export_parsing as _export_parsing,
)


def parse_text(text, source="<memory>"):
    return _parse_text(text, "squid", source)


def parse_config(config, root=None):
    return _parse_config(config, "squid", root)


def export_parsing(config, output, root=None):
    return _export_parsing(config, "squid", output, root)
