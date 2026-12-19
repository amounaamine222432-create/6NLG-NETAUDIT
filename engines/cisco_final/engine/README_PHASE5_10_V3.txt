6NLG — Phase 5.10, candidat V3 CLI
Installation additive. Requires all prior archives through CLI_REVIEW.
PYTHONPATH=. python3 -m unittest discover -s tests_cisco_defaults -q
PYTHONPATH=. python3 -m unittest tests_integration.test_cis90_all tests_integration.test_cis90_final_targeted -q
PYTHONPATH=. python3 -m cisco_defaults.cli_review_v3 --config R-6NLG-DEFAULTS.cfg --mode both --out phase510_v3_results
Output directory must not contain partial.json, complete.json or corresponding CSVs. No production verdict is replaced.
Optional --attestation path.json: copy the template and use snapshot_sha256 printed by the CLI. Reviewer and evidence_reference must identify the independent review and actual evidence; only attest individual controls and scopes genuinely verified. verified_inventory is a list of CIS IDs with complete relevant inventory; absence decisions use it only in complete mode. verified_scope maps supported scope keys to booleans; approved_exceptions lists independently reviewed CIS IDs for which non-applicability is justified. Do not invent attestations. Hash links the assertion to an IR snapshot but does not authenticate the reviewer or the underlying evidence. No implicit defaults activated. Do not use an attestation if the source is unverified.
Tests run on canonical/synthetic IR and reconstructed diagnostic IR; full config-to-IR CLI path to be verified under WSL. Not an exhaustive normative validation. No Flask modification.
