# 6NLG — Fusion V2 et vérification d'applicabilité

Patch à extraire dans 6NLG_ROUTEURS_FINAL_COMPLET, après V1 et la campagne 70.
Aucun changement au moteur CIS90, aux templates TTP, au normalisateur ni à la campagne existante.

## Changements
- Reconnaissance d'une forme explicite de directive RSA (`crypto key generate rsa general-keys modulus N`, bornes conservatrices 360–4096), exclusivement pour archivage et analyse hors ligne. Ne prouve pas la taille de clé installée. Aucun déploiement. Les variantes non reconnues restent bloquées.
- Import atomique d'une nouvelle ACL IPv4 standard non numérotée composée de commandes permit/deny et opérandes IPv4/any/host, avec log optionnel. Ordre et répétitions préservés. Les ACL existantes non numérotées divergentes restent bloquées ; pas de conjecture d'ordre. Les ACL étendues non numérotées restent non prises en charge.
- Les chevauchements de plages VTY restent conservativement bloqués ; les trois cas du corpus sont incompatibles. Les contradictions CDP restent bloquées. Il s'agit d'une union de preuves de même état, pas d'un interpréteur de commandes IOS séquentielles.
- CLI: --declare-complete et --defaults s'appliquent exclusivement à la configuration fusionnée. L'audit initial utilisé pour la comparaison est partiel. Les modes sont inscrits dans comparison.json. Les fichiers audit_initial/complete.* restent générés sans hypothèses de complétude, pour compatibilité de structure.
- Nouveau validateur d'applicabilité: lit une campagne (répertoire ou ZIP), réexécute les 87 contrôles sur chaque IR, vérifie absence en mode partiel, provenance et hypothèses des N/A, et présence des protocoles dans IR et CFG. Produit une matrice des 87 règles et un champ distinct d'applicabilité conditionnelle dans son propre rapport ; aucun verdict existant modifié. Le contrôle lexical n'est pas un parseur exhaustif. Le validateur cible les campagnes sans attestation externe et signale pour revue les N/A non liés à l'absence conditionnelle de routage.

## Reproduction WSL
```
PYTHONPATH=. python3 -m unittest test_config_merger test_config_merger_v2 test_applicabilite_generale test_fusion_cli_scope -v
PYTHONPATH=. python3 -m unittest discover -s tests_cisco_defaults -q
PYTHONPATH=. python3 validation_fusion_generale.py --out campagne_fusion_70_v2
PYTHONPATH=. python3 validation_applicabilite.py --campaign campagne_fusion_70_v2 --out validation_applicabilite_v2
```
La campagne existante retourne 1 si des cas sont bloqués ou non séparables. Consulter summary.json plutôt que de considérer automatiquement ce code comme un crash. Ne pas écraser un répertoire existant.

## Résultats locaux effectivement mesurés
- 44 tests unitaires réussis (25 V1, 12 V2, 6 tests d'applicabilité dont sous-tests sur 87 règles, 1 test CLI simulé).
- Suite historique 425 tests : 423 réussis, 2 sautés.
- Structure : 59/64 configurations séparables acceptées avec AST et idempotence identiques, 5 bloquées, 6 non séparables. Les 59 IR et verdicts V2 nécessitent une nouvelle exécution TTP sous WSL ; pas de résultat CIS V2 inventé.
- Applicabilité sur archive V1 WSL : 177/177 rapports réexécutés identiques, 15 399 lignes de contrôles, 1 730 N/A conditionnels (1 035 référence, 695 fusion), 0 alertes dans le périmètre du vérificateur. Les modes partiels n'ont produit aucun N/A.
- Matrice : 55 règles de base sans exception implémentée, 15 règles nécessitant une preuve de périmètre externe pour N/A dans notre moteur, 17 règles de routage pouvant devenir N/A conditionnel.
- L'oracle est ciblé, la complétude n'est pas vérifiée indépendamment et les réexécutions ne sont pas une validation universelle CIS. Le champ historique applicability=UNDETERMINED décrit la connaissance stricte, pas une erreur de verdict conditionnel. Les nouveaux rapports distinguent explicitement ce cas.

Les CFG et les rapports peuvent contenir des données sensibles ; ne transmettre que des archives de laboratoire ou protégées.
