# NetAudit MV-06-D : qualification des preuves complémentaires

Extension additive de MV-06-C validée sous WSL. Cisco, NDTS, normalisation RouterContractV1, Flask, fixtures, moteurs et tests historiques inchangés. Pas de topologie mixte. Aucun rapport statique n'est modifié, même si une attestation complémentaire est fournie.

## Résultats
| Cas | Juniper | Fortinet | Total (UNKNOWN) |
|---|---|---|---:|
| Audit statique nominal MV06C/D | 8 UNKNOWN | 2 UNKNOWN | 10 |
| Simulation preuves vides | 8 UNKNOWN | 2 UNKNOWN | 10 |
| Simulation preuves positives | 8 PASS candidats | 2 PASS candidats | 0 candidats UNKNOWN |
| Simulation preuves négatives | 8 FAIL candidats | 2 FAIL candidats | 0 candidats UNKNOWN |
| Simulation portée incomplète | 8 UNKNOWN | 2 UNKNOWN | 10 |
| Simulation non-applicabilité conditionnelle | 4 NA, 4 PASS candidats | 2 PASS candidats | 0 candidats UNKNOWN |

Les 10 UNKNOWN statiques restent 10 : aucune preuve réelle n'a été fournie. Les 73 UNKNOWN des scénarios dégradés restent inchangés. Les simulations positives sont des oracles hypothétiques des prédicats de qualification, pas des preuves que les configurations existantes satisfont les contrôles. Certaines affirmations positives sont volontairement contrefactuelles par rapport aux configurations statiques pour couvrir tous les chemins du logiciel. En mode revue, des contradictions statiques ciblées bloquent un PASS/NA candidat (p. ex. chiffrement absent, règles ISDB incomplètes, IPv6 configuré alors que NA est suggéré).

## Contrat des données
- JSON fermé: manifest.json et observations.json, clés uniques, taille limitée, pas de valeur de secret ou de texte libre dans les faits.
- Empreinte SHA-256 de la capture UTF-8 décodée (BOM exclu, LF logique), de l'observation et référence d'empreinte de l'artefact externe expurgé (stocké par l'auditeur hors du paquet).
- Identifiant pseudonyme de l'appareil et du relecteur, constructeur, version exacte Junos 23.2R1.13 ou FortiOS 7.4.3; timestamps UTC. Politique de fraîcheur de 30 jours en mode revue, choisie pour ce projet et configurable ultérieurement; non exigence CIS.
- Facts true / false / null: vrai, faux, non prouvé. Un périmètre incomplet donne UNKNOWN même en présence d'une violation alléguée. NA exige non-applicabilité et aucune preuve contradictoire dans les faits de contrôle. Un échec explicite sur un périmètre complet donne FAIL candidat. PASS exige tous les contrôles positifs.
- LAB_SYNTHETIC: qualification HYPOTHETICAL_SYNTHETIC_ONLY. Aucun résultat réel, aucun appareil inspecté, aucune valeur de secret, aucune licence inventée.
- REVIEWED_ATTESTATION: qualification HUMAN_ATTESTATION_CANDIDATE_NOT_AUTHENTICATED. Interdit de combiner avec les profils LAB historiques. Le moteur vérifie la structure, les empreintes du paquet et la cohérence statique ciblée, pas l'identité du relecteur, la provenance/contenu de la preuve externe, ni sa vérité. Un hash n'est pas une signature. Les candidats requièrent une revue humaine indépendante avant conclusion. L'identifiant et le mode ne constituent pas une barrière cryptographique contre une fausse déclaration.
- actual_audit_verdict demeure le verdict statique; candidate_verdict est séparé. Une règle déjà déterminée est conservée, jamais écrasée par la revue. Les 2.1 et autres critères peuvent avoir une composante manuelle, préservée dans le rapport statique.
- Aucun script n'interagit avec le réseau ou ne réalise de panne/attaque. Collecter seulement sur environnement autorisé et éviter toute modification de production.

## Rejouer les tests
    bash run_mv06d.sh
Tests historiques 249 + D 46 = 295. Le script vérifie le manifeste et les artefacts AB, CD, A, B, C et D.

## Préparer une vraie revue (à réaliser par l'auditeur)
Utiliser l'export expurgé d'un équipement autorisé, pas les fixtures synthétiques. Exécuter depuis le dossier extrait :
    python mv06d.py --init-review --config CONFIG.txt --evidence revue_device --device-id appareil-01 --reviewer-id auditeur-01
Le template contient des champs null; les dates sont initialisées à la création, à remplacer par les dates de collecte/revue effectives, au format UTC ISO. Remplir uniquement après examen des preuves. Chaque observation résolue nécessite artifact_sha256 (SHA-256 de l'artefact expurgé, conservé dans le dossier d'audit sécurisé). Ne pas transmettre de secrets ou de captures brutes sensibles. Un identifiant distinct par preuve est requis.
    python mv06d.py --seal-review --config CONFIG.txt --evidence revue_device --device-id appareil-01
Seal recalcule l'empreinte des observations après édition, ne signe ni n'authentifie le relecteur et ne change pas le hash de la configuration d'origine.
    python mv06d.py --review --config CONFIG.txt --evidence revue_device --device-id appareil-01 --out rapport_revue
La sortie review_candidate.json rapporte les candidats, contradictions, preuves absentes et le verdict statique préservé.

## Références
Le contrat reprend la liste des critères de PREUVES_MV06C.md et les sources candidates historiques. Références techniques complémentaires:
- Filtre RE: https://www.juniper.net/documentation/us/en/software/junos/routing-policy/topics/concept/firewall-filter-overview.html
- SEND: https://www.juniper.net/documentation/us/en/software/junos/neighbor-discovery/neighbor-discovery.pdf
- Chiffrement: https://www.juniper.net/documentation/us/en/software/junos/cli/topics/topic-map/encrypting-and-decrypting.html
- AAA fallback (documentation et article 2024): https://www.juniper.net/documentation/us/en/software/junos/user-access/topics/topic-map/junos-os-authentication-order.html et https://supportportal.juniper.net/s/article/Authentication-order-behavior-with-tac-plus-and-password
- Fortinet local-in/FMWP (documentation 7.2.8, confirmer 7.4.3): https://docs.fortinet.com/document/fortigate/7.2.8/administration-guide/393161/virtual-patching-on-the-local-in-management-interface
- Politique firewall FortiOS 7.4.3: https://docs.fortinet.com/document/fortigate/7.4.3/administration-guide/656084/firewall-policy
Les références guident la collecte, sans constituer une preuve de support sur le matériel réel.
