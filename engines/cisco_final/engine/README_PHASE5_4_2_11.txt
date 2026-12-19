Phase 5.4.2–5.4.11 — 76 controls, plus existing AAA (5.4.1).
Install with unzip -n from project root. Requires all previous phase archives, including AAA.
Run: PYTHONPATH=. python3 -m unittest discover -s tests_cisco_defaults -v
Run: PYTHONPATH=. python3 -m unittest tests_integration.test_cis90_all tests_integration.test_cis90_final_targeted -v
Python API: from cisco_defaults.family_candidates import evaluate_all_candidates, evaluate_family_candidates
report = evaluate_all_candidates(canonical_ir, partial_config=True)
For one family: evaluate_family_candidates(canonical_ir, family='snmp')
Families: administration, banners, passwords, snmp, ssh_ip, logging, ntp, source_interfaces, network_security, routing.
verified_inventory is a per-control list of externally reviewed inventory completeness attestations; never infer from partial_config=False. verified_scope and approved_exceptions likewise require independent review. Do not pass indiscriminately. Optional outputs/collected_at/now use existing evidence resolver for remaining families; AAA retains its existing API. Candidate status is provisional; official verdict is unchanged. No default activation. Historical predicates reused for controls without a specialized predicate; not a normative oracle. No full VTY operational coverage, SNMPv3 inventory parsing, or all routing contexts. Synthetic IR tests only for new module.
