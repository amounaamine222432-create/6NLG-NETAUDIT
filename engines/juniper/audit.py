"""Moteur d'audit Juniper - 178 controles."""

from engines.multivendor.runner import audit_config


def audit(source, out, *, lab_fixture=None):
    return audit_config(
        source,
        out,
        "juniper",
        lab_fixture=lab_fixture
    )
