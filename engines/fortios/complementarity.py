"""Qualification des preuves supplementaires FortiOS."""

from engines.multivendor.runner import audit_config


def review(source, out, evidence, device_id, *,
           lab_fixture=None):

    if not evidence or not device_id:
        raise ValueError("Evidence et device_id requis")

    return audit_config(
        source,
        out,
        "fortinet",
        lab_fixture=lab_fixture,
        evidence=evidence,
        device_id=device_id
    )
