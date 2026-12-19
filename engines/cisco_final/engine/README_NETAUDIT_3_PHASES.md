# NetAudit — intégration des trois phases
Mise à jour cumulative à installer sur la version routeurs ayant reçu CORRECTIF_IR_SNMP, CORRECTIF_ACL_SNMP et REVUE_10_UNKNOWN. Aucun prédicat, normalisateur ni moteur de fusion n'est remplacé.

- Phase 1 et 2 inchangées ; KPIs parsing et audit séparés. Les verdicts sont des comptes par règle sur le CFG sélectionné, pas des comptes de commandes. Le complément seul n'a pas de verdict CIS. Aucun bloc décision rapide.
- Phase 3 disponible après une fusion réussie. Télécharger le modèle JSON généré par l'audit exact, le renseigner uniquement avec preuves vérifiées, importer puis confirmer la déclaration. Les sorties show sont renseignées dans `outputs` du modèle, pas importées en CFG. Les mesures et revues humaines sont structurées selon les demandes détaillées. Ne jamais fournir de secrets. La revue est déclarative, non authentifiée ; les références et observations ne sont pas vérifiées contre une source externe.
- La simulation est réservée au laboratoire R-FUSION-LAB à 10 UNKNOWN identifiés ; les preuves fictives sont explicitement signalées. Aucun changement du CFG, de l'IR ni du résultat statique. Une preuve contredisant un verdict déjà déterminé bloque cette revue : examen séparé nécessaire.
- Les rapports final HTML, JSON, CSV indiquent les trois étapes, la provenance, les justifications, les limites et les remédiations issues du référentiel. Les résultats de simulation restent identifiés dans chaque export. Les 3 contrôles manuels restent exclus des 87 automatisés.
- Les rapports sont conservés en mémoire avec les limites existantes (30 min, 20 rapports globaux, 10 derniers identifiants par session) : télécharger avant expiration. Une nouvelle fusion impose un nouveau modèle documentaire. Ne pas renommer une simulation pour prétendre qu'elle constitue une preuve réelle.

## Installation
Depuis 6NLG_ROUTEURS_FINAL_COMPLET, activer le venv WSL existant, sauvegarder webapp_cis90_v2, puis extraire l'archive par unzip -o.

## Tests
PYTHONPATH=. python3 -m unittest test_review_interface test_review_remaining test_phase3_dynamic test_admin_review test_snmp_acl_conditional test_ir_fidelity_snmp test_netaudit_two_phases test_config_merger test_config_merger_v2 test_applicabilite_generale test_fusion_cli_scope -v

En local : 122 recensés, 111 réussis, 11 ignorés faute de Flask/TTP. Syntaxes Python, JS et Jinja vérifiées. Pas de test navigateur ni HTTP local. Les deux nouveaux tests HTTP et les neuf tests HTTP/TTP existants sont à exécuter sous WSL.

## Démarrage
PYTHONPATH=. python3 -m webapp_cis90_v2
http://127.0.0.1:5050

Utiliser examples_review_interface/test_unique_initial.cfg (partiel), puis test_unique_supplement_mixte.cfg (même instantané et complétude déclarée pour ce scénario synthétique). La phase 3 doit apparaître après la fusion. Cliquer sur Exécuter la simulation de laboratoire. Attendu : initial 2/0/85/0, fusionné 49/11/10/17, documentaire fictif 53/12/0/22 (PASS/FAIL/UNKNOWN/N/A). Ces totaux sont validés par le moteur sur IR de laboratoire ; le test intégral HTTP est à confirmer sous WSL.
