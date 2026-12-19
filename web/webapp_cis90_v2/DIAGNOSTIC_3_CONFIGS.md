# Diagnostic des trois configurations testées sur NetAudit CIS90

Quatre rapports HTML ont été transmis, dont deux exécutions identiques de `03_SYNTAXE_ET_DEPENDANCES.cfg`.

| Fichier | Parsing TTP | Résultat envoyé (complet) | Recalcul sur le même IR en mode partiel |
|---|---:|---|---|
| `01_ROUTEUR_RENFORCE.cfg` | 52 règles | 43 PASS / 38 FAIL / 6 UNKNOWN | **40 PASS / 0 FAIL / 47 UNKNOWN** |
| `02_ROUTEUR_VULNERABLE.cfg` | 31 règles | 1 PASS / 78 FAIL / 8 UNKNOWN | **1 PASS / 29 FAIL / 57 UNKNOWN** |
| `03_SYNTAXE_ET_DEPENDANCES.cfg` | 23 règles | 11 PASS / 68 FAIL / 8 UNKNOWN | **8 PASS / 5 FAIL / 74 UNKNOWN** |

Le décompte envoyé correspond exactement au moteur avec `partial_config=False`. La case « configuration complète » a donc été activée pendant ces analyses. Ces exemples ne sont pas exhaustifs ; **il faut décocher la case**.

Le parsing du troisième fichier produit bien 23 enregistrements, dont les références AAA, EIGRP et SNMPv3, mais les commandes mal orthographiées (`versoin`, `sorce-route`, `grop`) ne figurent pas parmi les commandes reconnues. La nouvelle interface affiche maintenant les lignes d'inventaire non reconnues par TTP, sans prétendre qu'il s'agit toujours d'erreurs IOS.

L'IR du fichier `03` contient explicitement `GROUP-INEXISTANT` (AAA) et `GROUPE-ABSENT` (SNMPv3), et un processus EIGRP nommé sans `key chain` définie. Leur présence ne suffit pas à démontrer que toutes les règles d'audit de dépendance sont correctes ; les validations sémantiques du moteur restent à poursuivre.

L'affichage de la source reste expurgé ; les secrets ne doivent pas être retransmis dans les exports.
