"""Normalisation specifique Juniper."""

from engines.multivendor.normalization import normalize_file


def normalize(source, out):
    return normalize_file(source, out, "juniper")
