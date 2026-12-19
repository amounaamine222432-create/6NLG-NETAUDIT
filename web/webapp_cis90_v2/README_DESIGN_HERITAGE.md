# NetAudit CIS90 V2 — Habillage de l'interface historique

Ce correctif concerne **uniquement l'interface et les rapports HTML**.

## Préservé

- Les API Flask `/api/stage/parsing`, `/normalization`, `/audit` et `/reports/...`.
- Le nouveau parseur `parser.run_ttp.extract`, la normalisation `normalizer.engine.normalize_captures` et le moteur `audit_engine.cis90_all.evaluate_cis90`.
- Les vues source / parsing JSON / IR JSON / audit / FAIL et les huit exports.
- La protection CSRF, la limitation de taille et l'expurgation des secrets de l'interface existante.
- La distinction mode configuration complète / partielle et les 3 contrôles manuels.

## Présentation

- Charte historique NetAudit SUP'COM × 6NLG: bleu nuit, turquoise, cartes et bandeau avec topologie.
- Tableau de bord avec nombre de règles implémentées, contrôles manuels et dernière campagne communiquée (352 tests OK).
- Rapports HTML autonomes, imprimables en PDF et alignés graphiquement sur les rapports historiques.
- Pas de réutilisation de l'ancien moteur CIS39 ni de l'ancien parseur.

## Installation WSL

```bash
unzip -o /mnt/c/Users/LENOVO/Downloads/6NLG_INTERFACE_CIS90_V2_STYLE_HISTORIQUE.zip
PYTHONPATH=. python -m unittest tests_integration.test_cis90_web_v2 -v
PYTHONPATH=. python -m unittest discover -s tests_integration -p 'test_*.py' -q
PYTHONPATH=. python -m webapp_cis90_v2
```

Actualiser le navigateur avec `Ctrl+F5` pour éviter de conserver les styles en cache.

**Prudence :** les 352 tests sont une campagne précédente fournie par l'équipe; le nombre affiché est un historique, pas une suite réexécutée par l'interface à chaque visite. Les 87 règles sont implémentées mais leur exactitude sémantique complète ne doit pas être présentée comme certifiée.
