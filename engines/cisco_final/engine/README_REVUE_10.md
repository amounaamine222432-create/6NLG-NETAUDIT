# Revue complémentaire NetAudit (CLI)
Prérequis : version routeurs avec correctifs IR/SNMP et ACL SNMP déjà installés. Aucun fichier moteur modifié. Copier le ZIP à la racine du projet et extraire.

Tests : `PYTHONPATH=. python3 -m unittest test_review_remaining test_phase3_dynamic test_admin_review -v`

Exporter depuis NetAudit le CFG fusionné et son JSON IR canonique corrigé, sous les noms fusion.cfg et fusion_ir.json à la racine. Les deux fichiers doivent correspondre au même instantané ; ce CLI ne reparcourt pas le CFG et ne vérifie pas leur correspondance. L'empreinte CFG et IR et audit lie les réponses au jeu fourni. Aucun défaut constructeur. Ne pas utiliser le fichier IR de laboratoire pour un vrai audit.

Simulation exclusivement R-FUSION-LAB : `PYTHONPATH=. python3 review_remaining.py --ir fusion_ir.json --config fusion.cfg --simulate --out revue10_lab`

Revue réelle : `PYTHONPATH=. python3 review_remaining.py --ir fusion_ir.json --config fusion.cfg --out revue10_template`
Remplir une copie de document.json avec auteur, référence et seulement les faits réellement vérifiés selon requirements.json. Les scopes et exceptions sont des attestations humaines, pas des inférences. Les mesures exigent référence, observation, coverage=true et value ; les reviewed_checks exigent référence, observation, coverage=true, applicable=true, criterion_satisfied booléen, et une revue humaine effective. Ne pas copier les hypothèses de simulation. Ne pas inclure de secrets. Les sorties show supportées nécessitent identité et date ISO avec fuseau (voir admin_review/core.py). Les attestations ne sont pas authentifiées.
`PYTHONPATH=. python3 review_remaining.py --ir fusion_ir.json --config fusion.cfg --document revue10_template/document.json --out revue10_reelle`

Le rapport documentaire est distinct de l'audit CFG et ne remplace pas ses résultats. Pas d'intégration HTTP. Le fichier review10_lab_ir.json reconstruit un export ancien (champs racine canoniques et liste AUX vide prouvée par rapport technique). Le rapport de simulation est produit sur cet IR, avec des hypothèses fictives et une correspondance CFG/IR non vérifiée. Les trois contrôles manuels restent hors des 87.
