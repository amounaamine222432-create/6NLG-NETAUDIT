# MV-06-C — Qualification ciblée des UNKNOWN nominaux

Extension additive du ZIP MV-06-B validé sous WSL. Les fixtures enrichies A (Fortinet) et B (Juniper) sont le point de départ. Les originaux historiques, Cisco, NDTS, RouterContractV1 et Flask ne sont pas modifiés. Pas de topologie mixte. Les profils LAB exigent l'empreinte exacte de la configuration, un périmètre explicite, l'absence d'ambiguïtés syntaxiques et la version déjà ciblée par A/B. STRICT délègue sans profil, et les verdicts déterminés sont conservés à entrée identique. Le scénario dégradé n'est pas modifié ; les cas négatifs supplémentaires sont testés par mutations isolées.

## Résumé
| Constructeur | Nominal avant | Même entrée C | Enrichi C | Dégradé avant/après |
|---|---:|---:|---:|---:|
| Juniper | 14 | 10 | 8 | 64/64 |
| Fortinet | 4 | 4 | 2 | 9/9 |
| Total | 18 | 14 | 10 | 73/73 |

Juniper nominal final: 96 PASS, 3 FAIL, 39 NA, 32 MANUAL, 8 UNKNOWN (178). Fortinet nominal final: 46 PASS, 0 FAIL, 3 NA, 13 MANUAL, 2 UNKNOWN (64).
Même entrée Juniper: 3 nouveaux FAIL (console disable, insecure, absence remote template) et 1 PASS (absence d'autoinstallation configurée). Deux règles déjà évaluées positivement par les couches précédentes après enrichissement (console), quatre nouvelles résolutions restantes Juniper par C sur enrichissement. Deux PASS Fortinet par C. 208 historiques + 41 C = 249 tests.

## Critères et limites
- 6.11.3/4: console déclarée dans la fixture: état de configuration par défaut et présence de disable/insecure. Vérification statique uniquement; désactiver la console peut rendre la récupération impossible. Ne pas appliquer ces exemples en production.
- 6.13: absence de la hiérarchie system autoinstallation dans capture synthétique fermée. Pas de preuve opérationnelle de ZTP/USB.
- 6.5.1/2: packet-rate 1000 et bucket-size 5, valeurs positives documentées, syntaxe moderne. La pertinence du seuil et le support matériel ne sont pas établis.
- 6.6.7: compte template remote avec classe personnalisée réellement déclarée; aucune preuve d'autorisation AAA effective. L'absence de template avec AAA externe déclaré est FAIL pour le critère statique.
- 4.2.3 Fortinet: tous les protocoles énumérés dans la source candidate (cifs ftp http imap mapi nntp pop3 smtp ssh) ont av-scan et outbreak-prevention block, et toutes les règles accept actives référencent un profil AV déclaré; la licence, la base et l'inspection effective (y compris TLS) ne sont pas prouvées.
- 5.1.1 Fortinet: stitch nommé activé, trigger explicitement IOC/event-based, les deux actions référencées sur les objets réels du scénario sont quarantine et quarantine-forticlient. Pas de preuve de déclenchement, sévérité réelle ou exécution/EMS.
- 2.1 Juniper reste UNKNOWN plutôt que reclassé PASS/MANUAL sur simple présence du filtre.
- Tous les PASS sont des critères statiques de la source candidate, non une certification officielle CIS. Les sources Fortinet consultées couvrent 7.4.x, dont certaines postérieures à 7.4.3; la validité de chaque ligne sur un appareil 7.4.3 exact doit être confirmée par une validation native. Les configurations sont fictives, non déployables telles quelles. Aucun secret réel ni preuve opérationnelle inventée.
- Le rapport strict par scénario est calculé sur l'entrée enrichie A/B de départ et ne doit pas être comparé directement au STRICT des originaux historiques. Les tests garantissent la délégation STRICT pour chaque entrée.

## Références constructeur
- Console (options et défauts): https://www.juniper.net/documentation/us/en/software/junos/junos-overview/topics/task/port-console-and-auxiliary-configuring.html
- Autoinstallation (hiérarchie): https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/statement/autoinstallation-edit-system.html
- ICMP: https://www.juniper.net/documentation/us/en/software/junos/transport-ip/topics/topic-map/icmp.html
- AAA remote template: https://www.juniper.net/documentation/us/en/software/junos/user-access/topics/topic-map/junos-os-user-authentication-overview.html
- Configuration encryption (EEPROM/key/commit): https://www.juniper.net/documentation/us/en/software/junos/cli/topics/topic-map/encrypting-and-decrypting.html
- FortiOS antivirus syntax 7.4.5: https://docs.fortinet.com/document/fortigate/7.4.5/cli-reference/110338989/config-antivirus-profile
- Outbreak license 7.4.1: https://docs.fortinet.com/document/fortigate/7.4.1/administration-guide/922423/configuring-an-antivirus-profile
- Automation stitches 7.4.8: https://docs.fortinet.com/document/fortigate/7.4.8/administration-guide/881990
- IOC trigger 7.4.0: https://fortinetweb.s3.amazonaws.com/docs.fortinet.com/v2/attachments/9193cdf6-ef51-11ed-8e6d-fa163e15d75b/FortiOS-7.4.0-CLI_Reference.pdf#page=1061

## Rejeu
bash run_mv06c.sh
NETAUDIT_PYTHON peut définir le Python du venv avec Pydantic 2. NETAUDIT_RESULTS_DIR définit la sortie. Le script vérifie le manifeste, les 249 tests, la reproduction des artefacts AB/CD/A/B/C et produit un tar.gz. Le rejeu local n'est pas un rejeu sur matériel ni un rejeu WSL utilisateur.
