import io
import os
import unittest
import zipfile
from pathlib import Path

from webapp_cis90_v2.app import create_app

ROOT = Path(__file__).resolve().parents[2]
ENGINE = ROOT / "engines"
MULTI = ENGINE / "multi"


class ComplementarityHTTP(unittest.TestCase):

    def setUp(self):
        os.environ["NETAUDIT_MV08_CLI"] = str(
            ENGINE / "netaudit.py"
        )

        self.app = create_app({"TESTING": True})
        self.client = self.app.test_client()

        response = self.client.get("/mv09")
        self.assertEqual(response.status_code, 200)

        with self.client.session_transaction() as session:
            self.csrf = session["csrf"]

        self.headers = {
            "X-CSRF-Token": self.csrf
        }

    def packet(self, fixture, scenario):
        directory = (
            MULTI / "evidence_mv06d"
            / fixture / scenario
        )

        self.assertTrue(directory.is_dir())

        buffer = io.BytesIO()

        with zipfile.ZipFile(
            buffer, "w", zipfile.ZIP_DEFLATED
        ) as archive:
            for path in directory.rglob("*"):
                if path.is_file():
                    archive.write(
                        path,
                        path.relative_to(directory)
                    )

        buffer.seek(0)
        return buffer

    def audit(self, vendor, fixture,
              scenario="positive", confirm="true",
              device_id=None):

        config = (
            MULTI / "samples_mv06c"
            / (fixture + ".txt")
        )

        return self.client.post(
            "/api/mv09/individual",
            headers=self.headers,
            data={
                "vendor": vendor,
                "configuration": (
                    io.BytesIO(config.read_bytes()),
                    config.name
                ),
                "evidence": (
                    self.packet(fixture, scenario),
                    "evidence.zip"
                ),
                "device_id": device_id or "lab-" + fixture,
                "lab_fixture": fixture,
                "confirm_lab": confirm
            }
        )

    def verify(self, vendor, fixture,
               expected, scenario, verdict):

        response = self.audit(
            vendor, fixture, scenario
        )

        self.assertEqual(
            response.status_code,
            200,
            response.get_json()
        )

        data = response.get_json()
        comp = data["complementarity"]

        self.assertEqual(
            comp["mode"], "LAB_SYNTHETIC"
        )

        self.assertEqual(
            data["counts"]["UNKNOWN"], expected
        )

        self.assertEqual(
            comp["native_unknown"], expected
        )

        resolved = (
            expected if verdict != "UNKNOWN" else 0
        )

        self.assertEqual(
            comp["candidate_resolved"], resolved
        )

        self.assertEqual(
            comp["hypothetical_remaining_unknown"],
            expected - resolved
        )

        self.assertTrue(
            comp["actual_verdicts_unchanged"]
        )

        self.assertFalse(
            comp["automatic_application"]
        )

        self.assertFalse(
            comp["evidence_truth_independently_verified"]
        )

        for row in comp["candidates"]:
            self.assertEqual(
                row["candidate_verdict"], verdict
            )
            self.assertEqual(
                row["actual_audit_verdict"], "UNKNOWN"
            )

    def test_fortios_positive(self):
        self.verify(
            "fortinet", "fortigate-compliant",
            2, "positive", "PASS"
        )

    def test_juniper_positive(self):
        self.verify(
            "juniper", "juniper-junos-compliant",
            8, "positive", "PASS"
        )

    def test_fortios_negative(self):
        self.verify(
            "fortinet", "fortigate-compliant",
            2, "negative", "FAIL"
        )

    def test_juniper_negative(self):
        self.verify(
            "juniper", "juniper-junos-compliant",
            8, "negative", "FAIL"
        )

    def test_fortios_partial(self):
        self.verify(
            "fortinet", "fortigate-compliant",
            2, "partial", "UNKNOWN"
        )

    def test_juniper_partial(self):
        self.verify(
            "juniper", "juniper-junos-compliant",
            8, "partial", "UNKNOWN"
        )

    def test_lab_confirmation_required(self):
        response = self.audit(
            "fortinet", "fortigate-compliant",
            confirm="false"
        )
        self.assertEqual(response.status_code, 422)

    def test_wrong_device_rejected(self):
        response = self.audit(
            "juniper", "juniper-junos-compliant",
            device_id="wrong-device"
        )
        self.assertEqual(response.status_code, 422)

    def test_csrf_required(self):
        response = self.client.post(
            "/api/mv09/individual"
        )
        self.assertEqual(response.status_code, 403)


if __name__ == "__main__":
    unittest.main(verbosity=2)
