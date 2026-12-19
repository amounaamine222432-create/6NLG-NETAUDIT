"""Localisation centralisee des composants natifs NDTS."""

from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]

ENGINES = ROOT / "engines"
CISCO = ENGINES / "cisco"

JOINT = CISCO / "joint"
JOINT_ENTRY = JOINT / "joint.py"

NDTS_ARCHIVE = JOINT / "engines/ndts_qualification.zip"
CIS_ARCHIVE = JOINT / "engines/cis_qualification.zip"

VPN_ARCHIVE = (
    ENGINES / "native_archives/NETAUDIT_P6_K_VPN_FINAL.zip"
)

TOPOLOGY = ROOT / "topology_replay_v1"

TOPOLOGY_ENTRY = TOPOLOGY / "run_final.sh"
TOPOLOGY_ADAPTER = TOPOLOGY / "adapter.py"
TOPOLOGY_NDTS = TOPOLOGY / "ndts_runner.py"

NATIVE_DISPATCHER = ENGINES / "netaudit.py"


def validate_paths():
    required = [
        JOINT_ENTRY,
        NDTS_ARCHIVE,
        CIS_ARCHIVE,
        VPN_ARCHIVE,
        TOPOLOGY_ENTRY,
        TOPOLOGY_ADAPTER,
        TOPOLOGY_NDTS,
        NATIVE_DISPATCHER
    ]

    for path in required:
        if not path.is_file():
            raise FileNotFoundError(path)

    return required
