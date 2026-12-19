# Campagne indépendante de reconstruction — 6NLG

Depuis la racine du projet WSL, avec le moteur générique V1 installé :

    PYTHONPATH=. python3 validation_fusion_generale.py --out campagne_fusion_70

Le code de sortie 1 indique au moins un cas non réussi (y compris blocage conservateur ou absence de séparation possible), pas nécessairement un crash. Consulter summary.json et cases.csv. Ne pas réutiliser un répertoire de sortie existant.

Le manifeste historique fournit 70 configurations, leurs empreintes SHA-256, les modes et les oracles ciblés. Le script sépare chaque configuration au milieu de ses objets globaux en conservant les blocs entiers; aucun fait ajouté. Le fragment initial est toujours audité en mode partiel; référence et reconstruction avec le même mode du manifeste. Le test compare l'AST, l'IR exact, les 87 verdicts dans chacun des deux modes et l'idempotence. Les oracles sont ciblés et non indépendamment certifiés. Les cas bloqués et non séparables ne sont pas des succès.

Fichiers : summary.json, cases.csv, comparisons.csv, not_applicable.csv, unknown.csv, oracle.csv et preuves par scénario. Le fichier not_applicable.csv indique les divergences vis-à-vis de la référence et des oracles disponibles, ainsi que la provenance et les hypothèses. Aucun verdict n'est forcé. Les résultats de la reconstruction ne mesurent pas la justesse absolue de CIS90. Les données peuvent contenir des secrets; ne partager que dans un cadre autorisé.

Validation locale : mode --structural-only exécuté sur 70 configurations : 43 AST équivalents et idempotents, 21 bloqués, 6 non séparables (un hostname uniquement). 25 tests existants réussis. TTP absent de l'environnement local; aucun audit CIS de la campagne n'y a été exécuté. Les fichiers structural_summary.json et structural_cases.csv documentent ces résultats. Le maximum de 12 180 comparaisons n'est pas un résultat acquis.
