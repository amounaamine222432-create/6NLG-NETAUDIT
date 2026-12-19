# 6NLG — CIS90, version de référence CLI 1.0.0

Archive autonome du code CLI à partir des exports du projet et du dernier correctif de routage. Cette version est une référence expérimentale, pas une certification CIS ni une autorisation d'activation automatique. Flask n'est ni inclus ni modifié. Les anciens modules et tests sont conservés pour la non-régression, sans utiliser les résultats candidats V1–V3 pour décider les verdicts. Les évaluateurs réutilisent certains prédicats historiques.

## Installation WSL
Extraire dans un nouveau répertoire, sans remplacer le projet validé. Réutiliser son environnement virtuel (TTP, ttp_templates, Pydantic 2). Les quatre templates upstream doivent correspondre exactement au package ttp_templates installé; ne pas mettre à jour automatiquement. Les versions exactes installées sous WSL ne figurent pas dans les journaux transmis. Pour les capturer : `python -m pip freeze > environment-wsl.txt`. `requirements-cli.txt` est indicatif, non un verrou de dépendances.

## Usage
```bash
PYTHONPATH=. python3 audit_cli.py --config R-6NLG-DEFAULTS.cfg --mode partial --out audit_strict
PYTHONPATH=. python3 audit_cli.py --config R-6NLG-DEFAULTS.cfg --mode both --declare-complete --assume-ios15-defaults --out audit_complete
PYTHONPATH=. python3 audit_cli.py --ir phase5_validation/corpus/ir/IR04-DIAGNOSTIC.json --mode both --declare-complete --assume-ios15-defaults --out audit_ir
```
`--declare-complete` signifie que l'utilisateur déclare le running-config exhaustif; ne prouve pas la couverture du parsing. `--assume-ios15-defaults` active des hypothèses documentées candidates, non des profils matériels homologués. Les verdicts stricts restent séparés. Le mode complet sans ces options ne déclare aucune complétude. Les options `--attestation`, `--defaults` et `--operational` sont transmises au moteur existant et conservent ses restrictions; ne pas fabriquer de preuve. Le moteur ne change pas les équipements. Les données de rapports peuvent contenir des informations d'infrastructure; conserver dans un emplacement privé.

Sorties : partial/complete JSON, CSV et HTML (selon le mode), manifest.json avec empreintes SHA-256 de l'entrée et des rapports. Le CLI n'écrase pas un répertoire de sortie existant. Les trois contrôles manuels ne sont pas notés. La sortie ne contient pas de copie brute de la configuration.

## Tests et campagne
```bash
PYTHONPATH=. python3 -m unittest discover -s tests_cisco_defaults -q
PYTHONPATH=. python3 -m unittest tests_integration.test_cis90_all tests_integration.test_cis90_final_targeted phase5_validation.test_campaign test_audit_cli -q
PYTHONPATH=. python3 phase5_validation/run.py --suite all --out release_campaign
```
Attendu si tous les tests réussissent : 425 + 26 = 451 (447 tests précédemment confirmés sous WSL + 4 nouveaux). Seuls les quatre nouveaux tests ont été exécutés pour le wrapper localement; l'environnement local ne possède pas TTP. Les autres tests d'intégration historiques, notamment web, sont conservés comme archives et ne font pas partie de la suite CLI certifiée par les journaux. Certains nécessitent les fichiers du dépôt original non livrés ici. Les documentations historiques peuvent pointer vers des fichiers absents de cet export.

## Résultats expérimentaux avant ajout du wrapper
Journaux WSL et rapports d'origine dans evidence/. 74 scénarios, 337 attentes, 324 concordances conditionnelles (96,14 %), 214 strictes (63,50 %), 312 historiques (92,58 %), 0 erreur d'exécution. 447 tests réussis sous WSL. 13 écarts demeurent (voir mismatches.csv) et 44 scénarios historiques (136 attentes) indisponibles. Les oracles ne sont pas tous approuvés indépendamment et ont servi à guider les corrections : ce corpus ne constitue pas un jeu de test tenu à l'écart. Le benchmark CIS IOS 15 v4.1.1 est archivé et la portée des défauts Cisco reste partiellement validée. Aucune certification ni exactitude universelle revendiquée. Le wrapper a été testé en parité sur l'IR de diagnostic, mais la campagne CFG doit être rejouée depuis l'archive finale.

Les fichiers de référence CIS proviennent des documents fournis dans le projet. Usage interne au projet; respecter les conditions de licence CIS et TTP. Les notices amont complètes absentes de l'export d'origine doivent être récupérées depuis le dépôt WSL avant toute redistribution externe.
