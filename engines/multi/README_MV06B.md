# NetAudit MV-06-B — Juniper, qualification statique

Extension additive de NETAUDIT_MV06_A.zip. Aucun fichier historique (sources, tests, fixtures, résultats) modifié, sauf SHA256SUMS qui couvre les nouveaux fichiers. Pas de topologie mixte, pas de changement de Cisco, NDTS, normalisation RouterContractV1 ni Flask. MV06A Fortinet est délégué tel quel. Sans profil MV06B (et sans profil LAB CD/ A), le mode STRICT est exactement délégué aux moteurs précédents.

## Contrat de preuve
- Les profils LAB sont réservés à ces fixtures synthétiques et liés à leur SHA-256; les scopes ne sont pas une autocertification de complétude sur un vrai équipement.
- Version exacte 23.2R1.13, sans groupes, désactivation, instances, logical systems ni interface-range; toute ambiguïté ciblée empêche un PASS nouveau.
- Une règle déjà évaluée par CD n'est jamais modifiée à configuration identique. Les verdicts des configurations enrichies sont comparés séparément. Les interfaces OOB sont déclarées dans un inventaire synthétique, pas une preuve d'isolation physique.
- PASS = critère de configuration de la source candidate, PAS certification CIS officielle. NA = protocole conditionnel non configuré dans le périmètre attesté. FAIL = contrôle requis absent ou constat négatif. MANUAL conservé. Aucun secret réel, ni validation cryptographique, ni preuve opérationnelle.
- Les fixtures sont des données pour test statique, pas des configurations prêtes à déployer; certains anciens réglages historiques pourraient être incompatibles avec Junos 23.2 (p. ex. SSHv1 sur SRX). L'exécution sur matériel/VM Junos n'a pas été réalisée. Ne pas appliquer ces configurations.
- Le code B ne force pas l'absence d'IPv6, le statut de console/diagnostic, le comportement effectif AAA, la robustesse des secrets ou le filtrage de RE. Les UNKNOWN restent nécessaires.

## Références constructeur
- Proxy ARP, défaut désactivé : https://www.juniper.net/documentation/us/en/software/junos/multicast-l2/topics/task/interfaces-configuring-restricted-unrestricted-proxy-arp.html
- Multicast echo, défaut répond : https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/statement/no-multicast-echo-edit-system.html
- SSH liste d'algorithmes à partir de 22.3 : https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/statement/system-edit-ssh-hostkey-algorithm-list.html
- SSH no-public-keys : https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/statement/ssh-edit-system.html — critère historique, ne pas interpréter comme recommandation moderne de désactiver les clés publiques.
- NTP clés/trusted-key : https://www.juniper.net/documentation/us/en/software/junos/time-mgmt/topics/concept/ntp-authentication-keys.html ; le support de type dépend du matériel. Le PASS de 6.7.5 signifie référence statique à clé configurée/trusted et ne garantit pas la valeur (redacted) ni la synchronisation.
- Archivage : https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/statement/archival-edit-system.html
- Router discovery : https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/statement/disable-edit-protocols-router-discovery.html — seule présence explicite désactivée retenue.
Les seuils (p. ex. 3 NTP, 2 syslog) sont ceux de la source candidate historique, non des valeurs par défaut du constructeur.

## Résultats
| Cas | STRICT UNKNOWN | CD même entrée | B même entrée | CD enrichi | B enrichi |
|---|---:|---:|---:|---:|---:|
| Juniper nominal | 97 | 45 | 19 | 37 | 14 |
| Juniper dégradé | 122 | 94 | 70 | 87 | 64 |

Fortinet A enrichi reste 4/9 UNKNOWN; les totaux de toutes les fixtures enrichies sont 18 (nominal) et 73 (dégradé). Les 32 MANUAL Juniper par cas et 13 Fortinet par cas ne sont pas des UNKNOWN. Juniper nominal enrichi : PASS 90 FAIL 3 NA 39 MANUAL 32 UNKNOWN 14. Dégradé : PASS 16 FAIL 36 NA 30 MANUAL 32 UNKNOWN 64.
Les différences sont documentées dans results_mv06b/transitions.csv; remaining_unknown.csv concerne Juniper. Les résultats Fortinet détaillés restent dans results_mv06a et sont rejoués/contrôlés octet pour octet.
Les oracles sont des critères techniques ciblés ; il ne s'agit pas d'une validation exhaustive de chaque règle CIS ni d'un test réseau réel.

## Rejouer sous WSL
Depuis le dossier extrait avec Python 3 et Pydantic >= 2 :
    bash run_mv06b.sh
NETAUDIT_PYTHON peut indiquer le Python du venv existant, NETAUDIT_RESULTS_DIR le dossier de destination.
Le script vérifie le manifeste, lance les suites historiques, A puis B, compare les artefacts CD, A et B, puis archive les résultats. Les résultats locaux sont reproductibles; un rejeu WSL utilisateur reste à faire.
