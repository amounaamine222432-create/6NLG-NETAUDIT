# NetAudit — MV-05 C/D
## Périmètre
Extension additive de MV05_AB (SHA256 du ZIP source : 600fc92f6e779b03485281134d1b3070682b0e99c485116a2097c2e9c63b8d68). Aucun fichier historique hors manifeste n'a été modifié. Cisco, NDTS, Flask et les topologies mixtes sont hors périmètre. Le contrat RouterContractV1 est conservé et aucune valeur implicite n'est injectée dedans.
* STRICT : délégation exacte à MV05_AB sans profil, mêmes diagnostics, IR et verdicts.
* LAB_AB : profil historique, inchangé.
* LAB_CD : extension de LAB_AB ; seules les lignes UNKNOWN peuvent devenir PASS, FAIL ou NA. Le profil doit déclarer le périmètre synthétique et correspondre au SHA256 du texte décodé. Le SHA256 lie le profil au contenu, mais ne prouve pas une collecte exhaustive ni l'authenticité d'un équipement.
* Les profils sont exclusivement des hypothèses de complétude de scénarios synthétiques, pas des attestations de production. Ne pas générer un profil à partir de n'importe quelle configuration réelle.

## C — Valeurs documentées
Le catalogue defaults_cd.json contient 10 entrées, avec chemin, version, valeur, règle et URL constructeur.
- Junos 23.2R1.13 : UTC, trois essais, seuil deux, délai cinq secondes, temps minimum vingt secondes, verrouillage cinq minutes (FAIL en regard du seuil candidat trente minutes). Les documents Juniper sont des références de commande génériques, avec historique d'introduction antérieur à 23.2 ; **pas une validation sur cette version exacte**. Cette hypothèse est limitée au LAB.
- FortiOS 7.4.3 : intrazone deny, password-policy status disable, logtraffic utm pour les politiques accept, et flags eventfilter enable. Références CLI pour 7.4.3 ; modèle synthétique FGT60F sans VDOM. Les options et défauts peuvent varier par modèle, contexte et migration. Le contrôle logtraffic ne déduit jamais PASS de ce défaut.
- Aucun défaut en présence d'une valeur explicite contradictoire, ni de version non prise en charge. Les groupes, instances, logical-systems, deactivate, VDOM, unset et doublons bloquent les nouvelles inférences selon le constructeur.
- Les valeurs par défaut sont des faits documentés sous hypothèses, pas des mesures opérationnelles.

## D — Inventaires complémentaires
Juniper : services (interdictions de configuration, NA pour REST/XNM-SSL/NETCONF absents), comptes/classes, root SSH, SNMP, loopback, NTP et destinations d'archive. Fortinet : zones, administrateurs, accès IPv4 des interfaces (blocage si IPv6 explicitement non sûr), inventaire SNMP (critère source agent activé, communautés vides, utilisateur v3 configuré), profils DNS, règles de firewall et filtres d'événements.
Les critères sont ceux du catalogue TMAegis candidat ; PASS statique ne garantit ni sécurité opérationnelle ni certification CIS officielle. Par exemple, présence d'un utilisateur SNMPv3 ne prouve ni ses secrets ni l'accès réseau ; eventfilter ne prouve ni livraison ni rétention ; les inventaires SNMP/SSH ne sont pas des recommandations universelles. NA signale l'inapplicabilité conditionnelle dans le scénario, pas une réussite de sécurité. Les règles requérant une configuration positive ou une observation externe restent UNKNOWN lorsque la preuve manque.
Les quatre diagnostics complexes (Protect RE, GTSM, complexité du mot de passe root, ordre ISDB) restent inchangés. Aucun remplacement de verdicts PASS/FAIL/NA/MANUAL historiques.

## Résultats (4 configurations synthétiques)
| Configuration | STRICT UNKNOWN | LAB_AB UNKNOWN | LAB_CD UNKNOWN | Réduction AB→CD |
|---|---:|---:|---:|---:|
| Juniper nominal | 97 | 78 | 45 | 33 |
| Juniper dégradé | 122 | 109 | 94 | 15 |
| Fortinet nominal | 33 | 33 | 27 | 6 |
| Fortinet dégradé | 41 | 41 | 39 | 2 |
| Total | 293 | 261 | 205 | 56 |

Nominal : 111→72 (-39, -35,1%). Total : 261→205 (-56, -21,5%). Les 90 MANUAL (2×32 + 2×13) restent manuels. Les étiquettes nominal/dégradé ne sont pas des vérités terrain ni des preuves d'exactitude exhaustive.
33 tests C/D en plus des 102 historiques, incluant non-régression, défauts, refus et contrôles adverses. Les références archivées AB fournies par l'utilisateur correspondent aux 18 artefacts AB hors journal de test ; le rejeu C/D compare 16 JSON historiques et 23 artefacts C/D octet par octet.

## Rejeu WSL
Dans un répertoire neuf (ne pas écraser la base) :
```bash
mkdir -p ~/projet-6nlg/NETAUDIT_MV05_CD
cd ~/projet-6nlg/NETAUDIT_MV05_CD
unzip /mnt/c/Users/LENOVO/Downloads/NETAUDIT_MV05_CD.zip
bash run_mv05cd.sh
```
Python 3 avec Pydantic 2 (utiliser l'environnement historique ; sinon définir NETAUDIT_PYTHON sur son exécutable). Le script vérifie les sommes SHA256, exécute les deux suites, exporte les résultats, compare les références et crée un TAR.GZ dans Downloads (ou NETAUDIT_RESULTS_DIR).
Fichiers : results_mv05cd/summary.json, transitions.csv, remaining_unknown.csv et pour chaque configuration strict.json, lab_ab.json, lab_cd.json, normalized.json, diagnostics.json. Les résultats inclus sont les résultats de l'exécution locale ; le test WSL côté utilisateur reste à effectuer.
