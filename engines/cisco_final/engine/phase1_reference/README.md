# Phase 1 — Référentiel documentaire consolidé

87 règles automatisées et 3 manuelles. Les conditions historiques sont des propositions, non des oracles indépendants. La source primaire CIS PDF n’est pas incluse dans les fichiers exploités : les extraits de l’archive sont conservés.

Les huit contrôles reconsultés chez Cisco restent soumis au périmètre; 79 autres nécessitent une revue indépendante. Aucun profil matériel ni défaut automatique approuvé. Pour 2.1.1.1.5, la valeur 3 est dans le texte CIS extrait et dans un exemple Cisco, non prouvée comme défaut par cette nouvelle consultation. Pour 2.2.5, les documents montrent une variation et une divergence avec le texte CIS.

Les colonnes PASS/FAIL/UNKNOWN/N/A proviennent de la formalisation précédente et ne constituent pas une approbation normative. Un défaut documenté ne satisfait pas nécessairement une obligation explicite. Ne jamais déduire une absence depuis null ou une collection vide sans couverture attestée.

Exécuter : python3 phase1_reference/validate.py
Le validateur vérifie seulement la structure et les invariants de sécurité; aucun changement du moteur existant.
