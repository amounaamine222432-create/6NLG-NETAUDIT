# 6NLG - CIS90 / Étape 1 : référentiel des exigences

Ce livrable constitue le catalogue préalable au futur moteur d'audit.

## Contenu

- `CIS90_REQUIREMENTS_PHASE1.json` : les 90 identifiants, la procédure Audit, la remédiation, la classe, les indices de portée et les cadres de décision.
- `CIS90_REQUIREMENTS_PHASE1.md` : version lisible, avec les 90 procédures Audit extraites du benchmark.
- `scripts/cis90_etape1_catalogue.py` : générateur reproductible à partir du PDF CIS 15 v4.1.1, disponible séparément dans le ZIP.

## Limites obligatoires

1. Le catalogue distingue 87 recommandations `Automated` et 3 recommandations `Manual`.
2. Les procédures Audit proviennent du PDF transmis ; leur interprétation en prédicats n'est pas encore validée.
3. `PASS`, `FAIL`, `UNKNOWN`, `NOT_APPLICABLE` sont définis au niveau du cadre de décision, mais aucun prédicat individuel n'est exécutable.
4. Les champs `*_predicate: null` et `implementation_status: NOT_IMPLEMENTED` sont intentionnels.
5. Ne jamais déclarer 90/90 ou 87/87 de couverture sémantique à partir de ce référentiel.

## Avant l'étape 2

Pour chaque contrôle, approuver : sa portée, les commandes IOS équivalentes, les négations, les dépendances, les cas de non-applicabilité et les quatre conditions de verdict. Conserver les preuves par ligne de configuration et ne jamais exposer de secrets.

Le moteur d'audit existant n'a pas été modifié.
