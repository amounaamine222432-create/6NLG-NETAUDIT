# 6NLG — extension documentaire V2 (phase 3 uniquement)
Pré-requis : release 6NLG_ROUTEURS_FINAL_COMPLET + correctif interface conditionnelle + 6NLG_PHASE3_DYNAMIQUE.
Arrêter Flask, extraire ce ZIP à la racine du projet, lancer les tests puis redémarrer Flask. Refaire l'audit pour regénérer les demandes. Le schéma de liaison v2 est conservé ; anciens documents compatibles. Les phases strict et conditionnel sont inchangées.

## Contrat JSON additionnel
Les nouveaux champs facultatifs sont `measurements` et `reviewed_checks`. Le HTML des demandes indique leurs clés et les règles ciblées, uniquement pour les UNKNOWN du rapport conditionnel. Conserver `binding`, `snapshot_sha256`, `reviewer`, `evidence_reference`. Ne pas mettre de secrets. Exemple de mesure (si demandée) :
```json
"measurements": {"logging_enabled": {"value": true, "coverage": true, "reference": "REF-001", "observation": "Journalisation activée, vérifiée sur le routeur"}}
```
Revue humaine (seulement pour un critère effectivement applicable, vérifié et couvert ; ce n'est pas un résultat automatique) :
```json
"reviewed_checks": {"1.2.4": {"criterion_satisfied": false, "applicable": true, "coverage": true, "reference": "REF-002", "observation": "Inventaire complet : aucune ACL d'administration VTY"}}
```
Les champs `scope` et `approved_exceptions` restent nécessaires pour N/A, selon les règles de la version précédente. Aucune décision libre PASS/FAIL/N/A n'est acceptée. Les booléens de revue représentent néanmoins une conclusion humaine, pas une déduction indépendante du moteur. Les notes libres restent sans effet. Les références et mesures sont conservées, le texte d'observation est haché. Les documents sources doivent être archivés séparément. Une contradiction détectée donne UNKNOWN ; la détection des contradictions n'est pas exhaustive (comparaisons scalaires explicites et décisions concurrentes). Les attestations ne sont pas authentifiées. Les mesures sont des faits déclarés et non une collecte automatique. Les critères du registre restent soumis à validation normative, notamment les niveaux de logging, l'absence d'objets, l'applicabilité SNMP et les règles exigeant une configuration explicite. Zéro UNKNOWN n'est possible que si les preuves ou les conclusions humaines sont suffisantes.

## Tests
`PYTHONPATH=. python3 -m unittest test_documentary test_phase3_dynamic test_admin_review test_legacy_document test_legacy_modes -v`

## R12 laboratoire
Le JSON de test séparé est exclusivement synthétique. Il est lié à l'audit R12 complet avec Defaults fourni par l'utilisateur. Ne pas importer sur un équipement réel. La simulation du nouveau résolveur sur le rapport enrichi existant a produit zéro UNKNOWN (27 mesures, 17 revues humaines, 5 exceptions déjà résolues). Le test intégral IR04 a également produit zéro UNKNOWN avec un scénario fictif. Ce n'est pas une validation de la justesse des 44 décisions R12, ni une validation de l'exécution CFG/Flask. Les données de revue synthétiques ne constituent pas une preuve opérationnelle.
