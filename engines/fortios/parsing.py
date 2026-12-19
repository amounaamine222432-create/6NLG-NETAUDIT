"""Parser FortiOS."""

from engines.multivendor.parsing import parse_config


def parse(source):
    return parse_config(source, "fortinet")
