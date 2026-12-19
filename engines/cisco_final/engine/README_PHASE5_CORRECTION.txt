Correctif ciblé phase 5 — installation depuis la racine projet, unzip -o (remplace uniquement cisco_defaults/verdicts_final.py). Sauvegarder ce fichier avant installation. Les oracles et corpus sont inchangés. Le moteur strict et historique restent intacts.
Corrige les décisions conditionnelles OSPFv2 par processus, zone et interface active, BGP direct simple, AUX 0, groupes SNMPv3, ACL SNMP absente, hostname et domaine absents. Les cas complexes, VRF OSPF, héritages, EIGRP et RIPv2, traps SNMP, ACL VTY, RSA, seuils SSH et logging, uRPF ne sont pas résolus par ce correctif. Pas d'activation automatique ni de certification. Hypothèse de complétude et couverture IR conservée.
Tests: PYTHONPATH=. python3 -m unittest discover -s tests_cisco_defaults -q
PYTHONPATH=. python3 -m unittest tests_integration.test_cis90_all tests_integration.test_cis90_final_targeted phase5_validation.test_campaign -q
Campagne: PYTHONPATH=. python3 phase5_validation/run.py --suite all --out phase5_corrected_results
TTP indisponible localement; seule la suite IR exécutée. Les 70 CFG doivent être rejouées sous WSL. Le correctif ne garantit pas 95% de concordance.
