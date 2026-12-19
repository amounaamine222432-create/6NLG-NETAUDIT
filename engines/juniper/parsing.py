"""Parser Juniper JunOS."""

from engines.multivendor.parsing import parse_config


def parse(source):
    return parse_config(source, "juniper")
