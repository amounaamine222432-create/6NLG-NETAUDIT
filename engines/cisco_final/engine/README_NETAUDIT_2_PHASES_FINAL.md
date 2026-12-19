# NetAudit — 2 phases / 5 rapports HTML

Mise à jour de présentation et routes web pour `6NLG_ROUTEURS_FINAL_COMPLET` après la version adaptative ou guidée. Aucune modification des moteurs TTP, IR, CIS ou fusion. Le module documentaire historique reste sur disque, mais ses routes, formulaires et exports sont désactivés. Les données JSON internes de l'API restent nécessaires au fonctionnement de l'interface.

## Installation WSL
Arrêter Flask, puis depuis la racine du projet :

```bash
cp -a webapp_cis90_v2 "webapp_cis90_v2_backup_$(date +%Y%m%d_%H%M%S)"
unzip -o 6NLG_NETAUDIT_2_PHASES_5_RAPPORTS.zip
PYTHONPATH=. python3 -m unittest test_five_reports test_config_merger test_config_merger_v2 test_applicabilite_generale test_fusion_cli_scope test_ir_fidelity_snmp test_snmp_acl_conditional -v
PYTHONPATH=. python3 -m webapp_cis90_v2
```
Actualiser avec Ctrl+F5. Les anciens tests d'exports ZIP/JSON ou de revue web ne sont plus des tests d'acceptation du nouveau contrat : leur disparition est intentionnelle.

## Comportement
Cinq liens après audit initial ; ils sont remplacés par cinq liens consolidés après fusion (pas de multiplication des rapports par instantané). Le complément est analysé techniquement, pas audité isolément. Une fusion bloquée conserve l'audit initial et expose le conflit. La source affichée est expurgée ; le hash est celui du CFG avant expurgation. Les champs IR non observés sont masqués. Les 87 règles restent consultables et les trois manuelles restent hors périmètre. Les filtres des rapports HTML autonomes utilisent JavaScript local ; l'impression inclut toutes les lignes. Les UNKNOWN résiduels sont conservés.

## Validation
98 réussites, 2 ignorés sur 100 tests sélectionnés (dont un nouveau test HTTP conditionnel). Chromium : navigation et filtres validés avec transport HTTP simulé, CFG fusionné par le moteur réel et audit réel sur l'IR initial exporté de R-CORE-LAB et une reconstruction de l'IR fusionné à partir des trois valeurs complémentaires observées. Ce n'est pas un nouveau parsing TTP. Flask/TTP non disponibles dans l'environnement de création : validation HTTP réelle à effectuer sous WSL.
