"""Facade de complementarite Cisco, sans declaration implicite."""
from engines.cisco.audit import audit

def review(source, out, *, operational=None, attestation=None,
           defaults=None, lab_profile=None, confirm_lab=False,
           mode="complete", declare_complete=False,
           assume_ios15_defaults=False, env=None):
    if not any((operational, attestation, defaults, lab_profile)):
        raise ValueError("Preuves complementaires requises")
    if lab_profile is not None and confirm_lab is not True:
        raise ValueError("Confirmation LAB requise")
    return audit(source, out, mode=mode,
                 declare_complete=declare_complete,
                 assume_ios15_defaults=assume_ios15_defaults,
                 operational=operational, attestation=attestation,
                 defaults=defaults, lab_profile=lab_profile, env=env)
