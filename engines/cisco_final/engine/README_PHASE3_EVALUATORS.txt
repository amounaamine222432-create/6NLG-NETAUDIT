6NLG — Phase 3: direct CLI evaluation (partial semantic completion)
Prerequisite: previous phase 2 resolver and all existing modules installed.
Additive files; no production/Flask change. No V1/V2/V3 verdict calls; imports
shared attestation/digest helpers and legacy predicate functions. The 87 IDs
are processed, three manual controls separate. This is not a certified engine.

Commands:
  PYTHONPATH=. python3 -m unittest tests_cisco_defaults.test_evaluators_final -v
  PYTHONPATH=. python3 -m unittest discover -s tests_cisco_defaults -q
  PYTHONPATH=. python3 -m unittest tests_integration.test_cis90_all tests_integration.test_cis90_final_targeted -q
  PYTHONPATH=. python3 -m cisco_defaults.evaluators_final --config R-6NLG-DEFAULTS.cfg --mode both --out phase3_direct_results
Use --ir with canonical JSON instead of --config if desired. Output directory must not exist.
Optional --attestation --defaults --operational take the earlier JSON formats.

Actual local tests: 19 new, 380 total defaults suite, 17 legacy tests passed.
Local diagnostic reconstructed from supplied compact IR + canonical defaults:
10 PASS, 1 FAIL, 76 UNKNOWN, 0 NOT_APPLICABLE in either mode, without external evidence.
The .cfg parser route must be verified under WSL. No claim of 87 independent oracles.

Open limitations:
- 1.2.4/5 and 1.5.5/6 intentionally UNKNOWN: ACL policy and direction not proven.
- Physical lines, universal collections, routing scopes require verified coverage;
  complete mode alone is not an attestation. Existing attestation schema does not
  cover every AAA ID. No invented attestations or profiles.
- BGP address families and certain inheritance/removal semantics remain deferred.
- uRPF needs exact interface scope, no verdict from a boolean alone.
- SSH threshold 60 s is a project interpretation; logging severity exact match
  accepted, other explicit levels unresolved pending normative arbitration.
- Loopback cardinality interpreted literally from title (requires independent review).
- Three previously supported conditional defaults only; no new profiles approved.
- Reused direct predicates and scoped routing checks remain subject to per-rule
  oracle validation, including duplicated or incomplete IR representations.
- Existing reports are not replaced; the output is a review, not production audit.
