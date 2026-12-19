# NetAudit CIS90 — nouvelle interface Flask autonome

Cette interface recrée les fonctionnalités de l'ancienne console, mais branche **exclusivement** la nouvelle chaîne `parser.run_ttp.extract` → `normalizer.engine.normalize_captures` → `audit_engine.cis90_all.evaluate_cis90`. Elle n'écrase pas la console CIS39 existante.

## Lancer depuis WSL, dans `6nlg_fusion_binome`

```bash
PYTHONPATH=. python -m unittest tests_integration.test_cis90_web_v2 -v
PYTHONPATH=. python -m webapp_cis90_v2
```

Ouvrir `http://127.0.0.1:5050` dans le navigateur.

Si Flask manque dans le venv : `pip install -r requirements-web.txt` (selon les dépendances du projet).

## Parcours utilisateur

1. Importer un `.cfg` ou `.txt` IOS (maximum 1 Mio).
2. Le navigateur lance séquentiellement les trois étapes. Chaque étape affichée « terminée » correspond à une réponse du serveur ; aucune progression fictive par minuterie.
3. Consulter les cinq onglets : source expurgée, parsing JSON, IR JSON, 87 règles CIS90, failles (`FAIL`).
4. Filtrer les règles par `PASS`, `FAIL`, `UNKNOWN`, identifiant ou chemin IR.
5. Télécharger les huit exports : source expurgée, parsing JSON et HTML, IR JSON et HTML, audit JSON et HTML, failles HTML.

Les rapports restent en mémoire pendant 30 minutes ; le serveur ne persiste pas les configurations originales. L'option « running-config exhaustif » doit être cochée uniquement si le fichier est effectivement complet.

## Limites

- « En temps réel » signifie **progression après chaque étape de calcul**. Le moteur ne transmet pas les 87 verdicts un par un au fil de leur exécution.
- Les contrôles manuels (3) restent distincts ; `UNKNOWN` n'est jamais converti artificiellement en conformité.
- Les 87 règles du moteur ne sont pas encore certifiées sémantiquement sur les 348 cas de référence.
- Cette première version exporte les rapports finaux en **HTML et JSON**, sans nouveaux exports PDF.
- Interface locale : pour un déploiement public, prévoir HTTPS, gestion des utilisateurs et durcissement applicatif.
