# NetAudit — P6-C : audit conjoint CIS90 + NDTS110

## État de livraison

Ce paquet fournit l'orchestrateur, le registre unifié de **200 contrôles** (87 CIS automatisés, 3 manuels, 110 NDTS automatisés), les deux moteurs historiques, leurs dépendances et leurs campagnes de qualification. Les sources CIS90 et NDTS110 ne sont pas modifiées. Le développement du dispositif est livré ; le statut de qualification conjointe complète **reste à confirmer sous WSL**. Les originaux historiques CIS (70 CFG, 4 IR) ne sont pas redistribués dans ce paquet.

## Installation WSL

```bash
mkdir -p ~/projet-6nlg/NETAUDIT_P6_C_JOINT_COMPLETE
unzip -o /mnt/c/Users/LENOVO/Downloads/NETAUDIT_P6_C_JOINT_COMPLETE.zip -d ~/projet-6nlg/NETAUDIT_P6_C_JOINT_COMPLETE
cd ~/projet-6nlg/NETAUDIT_P6_C_JOINT_COMPLETE
bash run_p6c.sh
```

Python 3.10+ et Bash. Aucun `sudo` ni installation réseau automatique. Le précontrôle sélectionne un interpréteur qui exécute **le véritable pipeline TTP officiel**, y compris le template VRF, et pas uniquement les imports de packages. Si `NETAUDIT_CIS_PYTHON` est déjà défini, cet interpréteur est testé seul : en cas d'échec, utiliser `unset NETAUDIT_CIS_PYTHON` et relancer. Le dernier environnement WSL de P6-B utilisait TTP 0.10.1, ttp-templates 0.6.22 et Pydantic 2.14.4. Ces versions sont des références de reproduction, pas des versions installées automatiquement.

Racine historique par défaut : `~/projet-6nlg/6NLG_V2_INTEGRATION_FINALE/6NLG_ROUTEURS_FINAL_COMPLET`. Overrides : `NETAUDIT_CIS_ROOT`, `NETAUDIT_CIS_CORPUS`, `NETAUDIT_CIS_PYTHON`, `NETAUDIT_EXPORT_DIR`. Le corpus CIS doit contenir les 74 originaux intacts. Pour NDTS, le lanceur utilise les copies de P2/P3/P4 et le corpus fournis dans le paquet P6-A+ afin de reproduire exactement les versions livrées.

## Qualification WSL

Le lanceur réalise :
1. Vérification de la distribution et des archives sources P6-A+ / P6-B (SHA-256), et des manifestes moteurs historiques.
2. 31 tests unitaires du nouveau comparateur.
3. Précontrôle de parsing brut officiel sur un CFG synthétique VRF.
4. Sept cas d'intégration ciblée : démonstration temporelle (2 routeurs, 2 snapshots, 30 captures) ; cinq cas SSH (alignement conforme, alignement non conforme, dérive runtime, SHOW absent, CFG absent) ; rejet d'une capture altérée. Cinq cas exécutent les deux moteurs sur le même paquet de captures ; les deux autres testent les échecs attendus. Les oracles SSH sont séparés des entrées. Les 10 résultats temporels attendus sont figés dans le qualificateur. Les cas sont synthétiques, la démonstration temporelle est reprise du moteur existant.
5. Replay réel NDTS P6-A+ : 330 cas synthétiques, 424 tests P2–P5, 440 historiques, 997 P6-A, campagne métamorphique.
6. Replay réel CIS P6-B du moteur installé : 74 entrées, 337 couples de verdicts, 13 écarts conditionnels historiques conservés.
7. Gate final : vérification des codes de retour, des comptes, des références individuelles, de la provenance et des résultats d'intégration. Un rapport local IR-only ne suffit jamais pour qualifier P6-C.

Statut attendu si tout réussit : `P6C_JOINT_QUALIFICATION_PASS`. En cas de problème : `P6C_INCOMPLETE_OR_FINDINGS`, code non nul. Export : `NETAUDIT_P6_C_JOINT_RESULTATS_*.tar.gz`. Les rapports d'échec restent disponibles ; le répertoire d'exécution privé est conservé si le lanceur échoue. L'export est réservé à la campagne synthétique fixe et aux exports de qualification des moteurs existants (sans captures brutes historiques). Ne pas partager les rapports natifs d'un audit de production sans vérification des données sensibles.

## Audit unifié (préparation P7)

L'API Python `joint.audit(args, runtime, work)` est utilisée par le CLI et la qualification. Les moteurs sont exécutés dans des processus indépendants avec leurs contrats IR natifs ; les modules homonymes ne sont pas importés dans le même interpréteur. Le rapport unifié est une couche d'orchestration, pas un nouveau moteur de règles ni une conversion approximative entre IR.

Démonstration temporelle :
```bash
# Utiliser l'interpréteur CIS choisi dans preflight.json (ou le définir explicitement).
python3 joint.py --out "$PWD/audit_demo_$(date +%s)" --cis-python "$NETAUDIT_CIS_PYTHON"
```

Démonstration SSH :
```bash
python3 joint.py --root "$PWD/examples" --case ssh_runtime_drift \
 --as-of 2026-12-15T10:05:00+01:00 --out "$PWD/audit_ssh_$(date +%s)" \
 --cis-python "$NETAUDIT_CIS_PYTHON"
```

Un audit personnalisé utilise un dossier `root/cases/<case>/inputs` respectant le contrat NDTS `netcapture/1` : `capture_contract.json`, `security_policy.json`, `sha256.json`, captures sous `snapshots/<snapshot>/<device>/`. Une date d'évaluation ISO 8601 avec fuseau est obligatoire. Les captures sont figées dans un dossier temporaire ; NDTS vérifie leur empreinte et les deux moteurs consomment les mêmes octets de CFG. Le rapport CIS est produit par équipement et snapshot à partir de l'unique `show running-config` de ce périmètre. Le rapport refuse les configurations absentes ou ambiguës (pas de fusion silencieuse). Les commandes SHOW et mesures JSONL alimentent NDTS ; elles ne sont pas transformées artificiellement en preuves CIS. Ce choix maintient les deux contrats historiques inchangés.

Sorties dans le dossier d'audit (privé, mode 0700) :
- `registry.json` : 200 identifiants, référentiel, famille, intitulé, type manuel/automatique.
- `joint.json` : synthèse par contrôle, détails par équipement/snapshot ou instance, statut d'exécution et limites.
- `joint.csv` et `joint.html` : vues de synthèse des 200 contrôles.
- `evidence_index.json` : identifiants, empreintes SHA-256, commande, provenance, équipement, snapshot et chemin de capture. Les observations CIS référencent le même identifiant source que NDTS.
- `cis/` et `ndts/` : rapports natifs complets, IR et qualification des preuves ; journaux d'exécution locaux.

## Règles de consolidation

Les verdicts natifs sont conservés. Pour un contrôle CIS, le statut strict est utilisé dans la synthèse, avec le verdict conditionnel et ses hypothèses séparés dans les détails. Le nouveau CLI conjoint utilise **le mode CIS partiel uniquement**, pour ne pas introduire de déclaration de complétude ou de défaut IOS supposé. Les modes CIS complet/conditionnel continuent d'être couverts par le replay historique P6-B. Les contrôles manuels sont affichés `MANUAL`, sans évaluation automatique.

Pour NDTS, le verdict natif de chaque périmètre est conservé, même si toutes les instances observées sont PASS. L'absence de preuve ou d'instance ne devient pas PASS. Les instances temporelles sont séparées des audits statiques par snapshot : un contre-exemple établi donne FAIL ; un PASS d'instance ne prouve pas la conformité globale d'une énumération incomplète. L'agrégation retient FAIL en présence d'un contre-exemple, sinon UNKNOWN si une partie manque, puis PASS/NOT_APPLICABLE selon les verdicts natifs. Un contrôle CIS avec une cible manquante ne peut pas être présenté globalement conforme. Pas de pourcentage unique de conformité sur 200 contrôles, car les scopes, l'applicabilité et le nombre d'instances ne sont pas homogènes.

## Preuves locales et limites

- `reports_local/unit_tests.log` : 31/31 tests de l'agrégateur.
- `reports_local/ndts_reexecution/` : nouvelle exécution intégrale NDTS avec le lanceur d’origine, 8/8 vérifications réussies, 330/330 scénarios, 424/424 tests unitaires, 440/440 historiques, 997/997 P6-A et 472/472 tests métamorphiques. L’archive de résultats réelle est incluse.
- `reports_local/qualification_final/summary.json` : 8/8 groupes de tests locaux (NDTS réel sur captures synthétiques, CIS réel sur IR synthétiques distincts, refus de données altérées). Les trois sondes CIS SSH sur IR produisent PASS/FAIL/UNKNOWN attendus. Le rapport local porte `P6C_LOCAL_COMPONENT_SMOKE_PASS` et indique zéro cas conjoint sur mêmes CFG. Il ne prouve pas la chaîne TTP brute.
- `reports_local/smoke/` : données natives synthétiques du premier test de consolidation, utilisées par les tests de l'agrégateur. `reports_local/qualification_final/temporal/` : rapport unifié plus récent avec index des 30 captures et CSV.
- `reports_local/gate_reference_test/summary.json` : essai du gate avec les archives WSL antérieures (pas un nouveau replay) et rapport local IR-only. Les deux régressions archivées correspondent aux références ; le gate refuse correctement la qualification globale en l'absence de précontrôle et de vrais cas conjoints.
- Deux tentatives de qualification locale ont été interrompues par la limite d'exécution de l'outil ; le passage local complet a ensuite réussi. Une erreur de traitement du préfixe `./` du manifeste CIS a été corrigée avant ce dernier passage.

Les 74 entrées CIS historiques ne sont pas disponibles ici et TTP n'est pas installé dans l'environnement local. Il faut donc valider le lancement complet dans WSL. Le statut de 200 contrôles représente la couverture du registre et des adaptateurs, pas 200 contrôles PASS. Les 13 écarts conditionnels historiques, 44 éléments historiques CIS indisponibles, 168 variantes NDTS dérivées, absence de revue indépendante à l'aveugle, absence de collecte active et absence de qualification IOS réelle restent des limites. SHA-256 assure la vérification d'intégrité, pas l'authenticité d'une signature. L'interface Flask P7 reste à construire sur l'API d'audit unifié.
