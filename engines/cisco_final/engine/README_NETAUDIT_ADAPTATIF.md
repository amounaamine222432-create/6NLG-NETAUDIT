# NetAudit Routeurs — interface et rapports adaptatifs

Correctif pour la version 6NLG_NETAUDIT_3_PHASES_FINAL, à appliquer à la racine du projet existant. Aucun changement des moteurs TTP, IR, CIS, fusion ni revue documentaire.

- Interface compacte : statistiques de référence retirées de l'accueil, indicateurs non dupliqués, détails repliables, familles observées, filtres CIS, demandes actualisées après fusion, exports regroupés.
- Rapport technique : familles TTP et IR observées, anomalies uniquement si présentes, commandes reconnues expurgées. False/0 et listes vides explicites restent visibles lorsqu'elles appartiennent à une section observée. JSON canonique inchangé.
- Rapports audit, non-conformités, comparaison, fusion, demandes et consolidé : tableaux et synthèses, matrices et barres, sans dump JSON. Le rapport consolidé statique HTML est disponible sans revue documentaire. Le rapport documentaire distingue simulation, document vide et revue déclarative non authentifiée. Les empreintes CFG brutes et les exports expurgés sont distingués.
- Les rapports et exports sont toujours soumis aux contrôles de session préexistants. Aucune nouvelle preuve inventée. Les 87 contrôles restent dans les annexes exhaustives et les exports.

## Installation
Arrêter Flask (Ctrl+C), activer le venv existant, sauvegarder webapp_cis90_v2 puis décompresser cette archive à la racine du projet.

## Tests
```
PYTHONPATH=. python3 -m unittest test_adaptive_reports test_review_interface test_review_remaining test_phase3_dynamic test_admin_review test_snmp_acl_conditional test_ir_fidelity_snmp test_netaudit_two_phases test_config_merger test_config_merger_v2 test_applicabilite_generale test_fusion_cli_scope -v
```
```
PYTHONPATH=. python3 -m webapp_cis90_v2
```
Ouvrir http://127.0.0.1:5050 et Ctrl+F5. Refaire les deux scénarios R-FUSION-LAB et R-OSPF-LAB. Le document vide de R-OSPF-LAB ne doit changer aucun verdict ; la simulation du premier scénario doit être signalée fictive. Tester les exports consolidés statiques et documentaires.

## Validation locale
131 tests recensés, 120 réussis, 11 ignorés (Flask/TTP indisponibles). Syntaxe JS/Python vérifiée. Rendu HTML consolidé contrôlé dans Chromium sur les exports R-OSPF-LAB ; les autres rapports structurés ont été générés et inspectés par leur structure HTML. L'intégration HTTP et la navigation complète restent à confirmer sous WSL. Les tests sont ceux du code existant et neuf nouveaux tests de présentation ; ne constituent pas une validation normative exhaustive.
