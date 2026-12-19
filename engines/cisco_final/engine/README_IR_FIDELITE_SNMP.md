# NetAudit — correctif IR et SNMP
À appliquer sur 6NLG_ROUTEURS_FINAL_COMPLET après les mises à jour deux phases et transitions. Sauvegarder les fichiers avant extraction. Aucun changement du parser, du normaliseur, de la fusion ou du JavaScript.

- /reports/.../ir_json exporte le contrat canonique complet (null, listes vides, false, 0, objets requis), et non la projection lisible. L'API d'affichage masque les null mais conserve les listes vides. Les exports parsing restent inchangés.
- Trois nouvelles branches conditionnelles pour 1.5.2/1.5.3/1.5.4 : uniquement avec complétude déclarée, applicabilité établie et absence de conflit. Inventaire non vide; classification vérifiée pour les noms interdits, RO explicite pour toutes les communautés. Les FAIL explicites et le verdict strict existant ne sont pas modifiés. Aucun défaut ajouté; pas de déduction de non-applicabilité. Un inventaire absent/vide reste UNKNOWN dans cette nouvelle branche.
- Tests locaux: 141 recensés, 130 réussis, 11 ignorés (dépendances web/TTP absentes). Voir validation_ir_snmp.log. Le test HTTP réel doit être exécuté sous WSL. L'export historique ne peut pas reconstituer ses listes perdues; réexporter depuis une nouvelle analyse.

```bash
PYTHONPATH=. python3 -m unittest test_ir_fidelity_snmp test_netaudit_two_phases test_config_merger test_config_merger_v2 test_applicabilite_generale test_fusion_cli_scope tests_cisco_defaults.test_verdicts_final tests_cisco_defaults.test_evaluators_final tests_cisco_defaults.test_integration_contract tests_cisco_defaults.test_phase5_routing_completion -v
PYTHONPATH=. python3 -m webapp_cis90_v2
```
