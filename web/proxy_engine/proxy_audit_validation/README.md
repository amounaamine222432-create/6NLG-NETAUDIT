# 6NLG — Validation statique Proxy

Depuis le projet `~/projet-6nlg/6NLG_PROXY` :

```bash
python3 proxy_audit_validation/repair_corpus.py
python3 proxy_audit_validation/test_integrated.py
python3 proxy_audit_validation/test_corrections.py
python3 proxy_audit_validation/benchmark.py output/benchmark_validation.json
python3 proxy_audit_validation/audit.py
```

Python >= 3.10. Pas de nouvelle dépendance pour ces cinq commandes. Le générateur corrigé optionnel requiert Jinja2 (déjà utilisé par le projet). Ne pas le relancer dans le dossier principal : `python3 proxy_audit_validation/generate_proxy_configs.py --root /tmp/6nlg_generator_fixed`.

## Réparation
Le script lit les IR V5 et les sources synthétiques locales. Il vérifie chaque directive du fichier brut contre l'IR avant de corriger la concaténation exacte `blockedhttp_access`. Il ne modifie pas les originaux. Il crée `output/repaired_sources/`, `output/ir_validation/`, `output/corpus_repair_report.json`. Si la source manque ou diffère, il s'arrête avec `output/corpus_repair_blockers.json`. Les dix fichiers corrigés ont été comparés aux rendus du générateur corrigé. Les 200 fichiers synthétiques comprennent désormais 192 contenus bruts uniques (8 paires de doublons), conservés pour comparer les résultats sur 254 entrées. Ne pas les présenter comme 254 configurations uniques.

## Benchmark et résultats
`benchmark.py` encode 131 cas et leurs verdicts attendus, définis séparément du moteur, en analysant le texte avec le parser V3. Ces cas sont des fixtures structurelles; certains sont volontairement incomplets ou invalides. Ce ne sont pas 131 tests natifs ni un jeu indépendant au sens d'une validation par un tiers. `baseline_131.json` est l'exécution des mêmes oracles sur la version corrected; `after.json` sur la nouvelle version. 117/131 avant, 131/131 après; corrections de 3 faux PASS, 9 UNKNOWN évitables, un FAIL au lieu de N/A, un N/A au lieu de UNKNOWN. Les cas spécifiques de buffers non standard restent UNKNOWN (CIS 5.2.3, pages 137–139). Le premier brouillon d'oracle a été rectifié sur ce point après consultation du PDF; il n'imposait pas un seuil absent du CIS. `validation_summary.json` décrit les métriques et doublons.

## Limites
Les 54 sous-contrôles couvrent des critères statiques ciblés, pas 54 preuves exhaustives de conformité. 51 ont au moins un cas PASS et un cas FAIL; SQ-11 et CIS 5.2.3 ont PASS/UNKNOWN; CIS 4.1.5 a UNKNOWN/N/A seulement, sans validation des suites cryptographiques. Les résultats de cas d'authentification Squid sont conditionnels à l'état authentifié abstrait; aucune simulation de challenge. Les checks NGINX TLS avec `ssl_reject_handshake` sont structurels et nécessitent une version qui supporte cette directive. Le port implicite 80 est une hypothèse du profil laboratoire avec master privilégié. Les sockets qui se recouvrent restent indéterminés. Les critères et seuils de policy.json sont proposés pour le laboratoire et non universels. Les 12 vérifications système sont MANUAL. Pas de certification CIS, ni d'audit réseau réel, ni de preuve de précision globale. Les 10 corrections de configuration n'ont pas été validées par Squid natif dans le conteneur (binaire absent).

Références : CIS NGINX Benchmark v3.1.0 fourni par l'utilisateur, documentation NGINX et Squid référencée dans catalog.json. Aucun PDF CIS redistribué dans cette archive.
