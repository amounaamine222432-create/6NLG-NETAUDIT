"""Moteur d'audit FortiOS - 64 controles."""

from engines.multivendor.runner import audit_config


def audit(source, out, *, lab_fixture=None):
    return audit_config(
        source,
        out,
        "fortinet",
        lab_fixture=lab_fixture
    )
