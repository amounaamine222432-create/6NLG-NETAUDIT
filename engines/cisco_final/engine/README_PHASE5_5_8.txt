Phase 5.5–5.8 — conservative candidate guard
Install after 5.4.1 and 5.4.2–11. No existing file replaced.
API: from cisco_defaults.verdict_guard import evaluate_guarded_candidates
report = evaluate_guarded_candidates(ir, partial_config=True)
Same optional arguments as evaluate_all_candidates (except family selection).
The guard preserves baseline and retained verdicts. It records candidate before guard,
candidate after guard, blockers and transitions. No automatic default activation.
Conservative policy: historical predicates without independent review are downgraded
when they yield PASS/FAIL; this is not a finding of nonconformance. NTP trust is a
supplementary review gate, not an independently validated CIS 2.3.1.4 requirement.
AAA source coverage is deferred. Scope attestations remain external and unauthenticated.
Tests: PYTHONPATH=. python3 -m unittest discover -s tests_cisco_defaults -v
Regression: PYTHONPATH=. python3 -m unittest tests_integration.test_cis90_all tests_integration.test_cis90_final_targeted -v
