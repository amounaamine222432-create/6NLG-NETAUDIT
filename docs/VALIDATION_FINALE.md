# 6NLG — Validation technique finale

Date : 19 décembre 2026
Environnement : Ubuntu WSL, Python 3.10.12

## Moteurs intégrés

- Cisco IOS : 90 contrôles CIS
- FortiOS : 64 contrôles
- Juniper Junos : 178 contrôles
- Squid : 20 contrôles
- NGINX : 46 contrôles
- NDTS : audit collectif et topologique

## Validation

- 20/20 tests automatisés réussis
- 53/53 oracles proxy validés
- 2554 fichiers de distribution vérifiés
- Cinq moteurs exécutés depuis une copie portable
- Bundle collectif exécuté sans erreur
- Topologie full et reference-ir validées
- Complémentarité FortiOS et Juniper validée
- Verdicts natifs préservés

## Qualification topologique LAB

CIS : 270 contrôles, 0 UNKNOWN combiné.
NDTS : 155 instances, 0 UNKNOWN combiné.

## Limites

Les preuves LAB sont synthétiques.
Les résultats conditionnels ne remplacent pas
les verdicts stricts.
Les contrôles manuels restent à vérifier.
La conformité réelle en production reste à établir.
La portabilité est testée sur la même machine WSL.
La validation visuelle du navigateur reste reportée.
