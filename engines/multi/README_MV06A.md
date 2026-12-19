# NetAudit MV-06-A — qualification Fortinet
Base : ZIP MV05_CD validé localement et via WSL par l’utilisateur. Ce paquet est autonome et conserve tous les fichiers historiques (sauf manifeste et correction ciblée du détecteur mv03.py).

## Correction du détecteur
La frontière de mot regex après `security` classait à tort le paramètre Fortinet `set security-level auth-priv` comme une commande Junos. Remplacement par une frontière de jeton (espace ou fin de ligne). Ce correctif générique ne modifie pas le moteur Cisco ; le test de format mixte reste négatif. Les 23 résultats MV05-CD sont comparés octet par octet lors de chaque rejeu.

## Comparaisons séparées
Les fichiers historiques samples/ restent intacts. Les deux captures synthétiques alternatives sont dans samples_mv06a/. Elles ajoutent volontairement des valeurs et périmètres de règles omis ; il ne s’agit ni de captures réelles complètes ni de modèles de durcissement déployables. Certaines commandes sont reprises du catalogue candidat ou de versions proches de FortiOS 7.4 : une exécution sur équipement réel de version exacte reste nécessaire. Les certificats et licences ne sont pas testés. Aucune topologie mixte, aucun ajout au contrat RouterContractV1, aucun changement Cisco/NDTS ou Flask.

| Fortinet | LAB CD historique | MV06A même entrée | CD entrée enrichie | MV06A entrée enrichie |
|---|---:|---:|---:|---:|
| Nominal UNKNOWN | 27 | 24 | 16 | 4 |
| Dégradé UNKNOWN | 39 | 39 | 9 | 9 |
| Total UNKNOWN | 66 | 63 | 25 | 13 |

Sur mêmes entrées, 3 UNKNOWN deviennent 2 PASS et 1 FAIL. Sur entrées enrichies, 53 UNKNOWN sont résolus par rapport aux anciens scénarios (41 par ajout de preuves avec CD et 12 par évaluateur MV06A sur ces entrées). Ne pas confondre les deux comparaisons. Les 13 résultats MANUAL par échantillon sont conservés.

### Contrôles MV06A
- Nom de machine non-factory et trusthost1 de tous les administrateurs locaux : critères statiques du catalogue, sans preuve IPv6/SSO/runtime.
- Inventaires SNMPv3 : destinataires concrets et queries explicitement désactivées. Ne prouve pas la validité de clés ni l'accès en SNMP GET.
- Services des règles accept actives : ensemble limité de services prédéfinis, refus en cas de groupe identifié. Les politiques et états doivent être explicites ; pas d'évaluation des groupes ou ordre effectif.
- Journalisation implicite IPv4/IPv6 et politiques explicites : défaut documenté disable pour les deux flags, seulement sous profil synthétique de complétude. Pas de preuve de réception/rétention.
- Liens politiques → IPS/DNS/AppControl : références existantes, UTM explicite et rôle WAN ; les références manquantes ou groupes de profils non résolus restent UNKNOWN. Pas de simulation du trafic.
- Deux règles SSL VPN passent en NA si le service est explicitement désactivé ; aucune inference sur IPsec.
- Conservation de tous les verdicts déjà résolus à entrée identique, et des verdicts déterminés dans les deux scénarios historiques lors de l'enrichissement.

## Sources et limites
Catalogue TMAegis candidat déjà inclus (pas de certification CIS).
- Fortinet 7.4.3 CLI log setting (défauts confirmés) : https://docs.fortinet.com/document/fortigate/7.4.3/cli-reference/196223761/config-log-setting
- Fortinet 7.4.3 CLI firewall policy : https://docs.fortinet.com/document/fortigate/7.4.3/cli-reference/333889629/config-firewall-policy
- Fortinet 7.4.3 HA : https://docs.fortinet.com/document/fortigate/7.4.3/administration-guide/357558/ha-active-active-cluster-setup
- Fortinet 7.4.0 CLI SNMP (syntaxe proche, pas de défaut extrapolé) : https://docs.fortinet.com/document/fortigate/7.4.0/cli-reference/55620/config-system-snmp-user
- Fortinet 7.4.2 CLI SSL VPN (syntaxe proche, pas de défaut extrapolé) : https://docs.fortinet.com/document/fortigate/7.4.2/cli-reference/326620/config-vpn-ssl-settings
- Fortinet 7.4.2 CLI IPS et application (syntaxe proche) : https://docs.fortinet.com/document/fortigate/7.4.2/cli-reference/356620/config-ips-sensor et https://docs.fortinet.com/document/fortigate/7.4.2/cli-reference/390620
- Fortinet 7.4.10 CLI AV (syntaxe proche) : https://docs.fortinet.com/document/fortigate/7.4.10/cli-reference/252375733/config-antivirus-settings
- Fortinet 7.4.2 automatic updates : https://docs.fortinet.com/document/fortigate/7.4.2/administration-guide/547335/automatic-updates
Le profil LAB est une hypothèse de complétude liée au hash de la capture, et non une preuve d'origine ou d'exhaustivité. Le mode STRICT reste sans nouvelles inférences. Les quatre UNKNOWN nominaux restants : virtual patch (licence/DB/périmètre), ISDB (ordre/objets), outbreak prevention (protocoles et profil actif), quarantine (trigger/actions). Ils ne sont pas forcés.

## Rejeu WSL
Extraire dans un nouveau répertoire. Lancer `bash run_mv06a.sh` dans le répertoire extrait. Python 3 et Pydantic 2 requis ; NETAUDIT_PYTHON est optionnel. Le script exécute 135 tests historiques + 36 MV06A, vérifie les fichiers de référence CD et MV06A, puis produit un TAR.GZ dans Downloads (ou NETAUDIT_RESULTS_DIR). Les résultats inclus ont été obtenus localement, pas sur le WSL de l'utilisateur.
