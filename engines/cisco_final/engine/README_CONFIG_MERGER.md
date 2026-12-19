# 6NLG — Fusion générique de configurations brutes (V1)

Module autonome Python 3.10+, sans IA ni dépendances externes pour la fusion. Aucun fichier existant du parseur TTP, normalisateur ou CIS90 n'est modifié. Les tests ne sont pas utilisés par l'algorithme.

## Contrat
Les entrées sont des extraits de configuration IOS indentés représentant le même équipement et le même état, pas une suite de commandes de remédiation. Le programme ne contacte aucun routeur et ne déploie rien. Les fichiers originaux ne sont jamais modifiés. Les commandes absentes ne signifient pas désactivées. Le moteur assemble les faits compatibles, sans politique last-write-wins.

## Usage
Depuis la racine 6NLG_ROUTEURS_FINAL_COMPLET :

    PYTHONPATH=. python3 -m unittest test_config_merger -v
    PYTHONPATH=. python3 -m config_merger.cli --initial initial.cfg --supplementary complement.cfg --out fusion_01

Plusieurs compléments : `--supplementary a.cfg b.cfg c.cfg`.
Pour réinitialiser la chaîne existante, ajouter `--audit --same-snapshot`. Le mode de complétude reste non déclaré par défaut. `--declare-complete` seulement si l'ensemble est réellement complet, `--defaults` seulement si le profil de valeurs par défaut est applicable. Aucun de ces drapeaux ne constitue une preuve indépendante.

Sorties : `merged.cfg` (uniquement si aucun conflit), `merge_report.json`, `conflicts.json`, `provenance.json` (événements de fusion, sources, lignes et empreintes). Avec audit : `initial_ir.json`, `merged_ir.json`, `audit_initial/`, `audit_merged/` (exports natifs JSON/CSV/HTML) et `comparison.json`. Un dossier de sortie déjà existant est refusé. Code retour 2 si fusion bloquée. Les événements `added` dans un rapport bloqué décrivent des candidats, pas des ajouts publiés.

## Algorithme
1. Lecture UTF-8, analyse hiérarchique par indentation et contextes reconnus, traitement des bannières et sorties explicites.
2. Identité des objets par contexte : singleton, clé, bloc, ligne/plage, ACL numérotée. Les identités sont définies dans un registre extensible (`engine.py`), indépendant du corpus.
3. Union récursive ; doublons identiques ignorés ; nouvelles valeurs compatibles ajoutées ; contradictions, overlaps ou ambiguïtés bloqués.
4. Reconstruction de CFG et vérification aller-retour de l'arbre. Si aucun ajout, le texte original est conservé. Si ajout, les commentaires et séparateurs sont reconstruits/omis et l'indentation est normalisée.
5. Optionnellement, réutilisation de `cli.normalize` et `audit_cli.main` pour les deux entrées (avant/après). Aucune règle CIS dupliquée.

## Limites explicites
Le moteur est une base générique conservatrice, pas une grammaire Cisco IOS exhaustive. Les expressions de registre identifient les familles et ne valident pas tous les arguments IOS. Les syntaxes inconnues nouvelles sont bloquées ; un contexte contenant des commandes inconnues peut bloquer des ajouts pourtant valides. Les chevauchements VTY et insertions ACL avant la dernière séquence sont bloqués et non automatiquement résolus. ACL non numérotées nouvelles, commandes abrégées hors alias reconnus, certaines variantes NAT/QoS/VPN, contextes opaques, sémantique des commandes destructives et dépendances inter-contextes demandent extension ou revue. Les négations ne sont pas interprétées comme des opérations de modification du routeur. L'équivalence d'arbre n'est pas une garantie d'équivalence IOS ou d'exhaustivité du parsing TTP. La détection des contradictions n'est pas exhaustive.

Le CFG peut contenir des secrets ; protéger les sorties et ne pas partager sans redaction. Les empreintes ne sont pas une anonymisation.

## Validation
Tests unitaires locaux : voir validation_config_merger.log. Essai supplémentaire avec une configuration R12 existante et cinq commandes manquantes : fusion et idempotence réussies. Ce n'est pas une validation de toutes les familles Cisco. Le pipeline TTP/CIS90 bout en bout n'a pas été exécuté localement car ttp/ttp_templates ne sont pas installés dans l'environnement de création ; utiliser WSL pour cela. La campagne multi-configurations reste une étape séparée.
