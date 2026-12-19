# 6NLG — NETAUDIT

## Audit et analyse de configurations de routeurs, proxies et SD-WAN

**SUP'COM — Projet tutoré 6NLG — 2026**

---

## 1. Présentation du projet

NETAUDIT est une plateforme d'audit automatisé de configurations
d'équipements réseau et de proxies.

Elle permet d'analyser les configurations, de normaliser les données
extraites, d'évaluer les règles de sécurité et de produire des rapports
d'audit structurés.

La plateforme prend en charge :

- Cisco IOS
- Fortinet FortiOS
- Juniper Junos
- Squid Proxy
- NGINX
- Audit topologique Cisco CIS/NDTS
- Analyse complémentaire des preuves opérationnelles

## 2. Objectifs

- Automatiser l'analyse des configurations réseau.
- Extraire les paramètres de sécurité par parsing.
- Construire une représentation intermédiaire normalisée (IR).
- Évaluer les configurations selon les référentiels de sécurité.
- Identifier les non-conformités et les informations manquantes.
- Réduire les verdicts UNKNOWN grâce aux informations complémentaires.
- Préserver la traçabilité des résultats.
- Centraliser les moteurs dans un point d'entrée unique.

## 3. Architecture fonctionnelle

```text
          Configuration réseau / Proxy
                       |
                       v
             Identification du vendor
                       |
                       v
                    Parsing
                       |
                       v
              Normalisation vers IR
                       |
                       v
               Moteur d'audit natif
                       |
                       v
              Verdicts de sécurité
                       |
          +------------+------------+
          |                         |
          v                         v
    Rapport initial         Analyse complémentaire
                                    |
                          Preuves / profils / contexte
                                    |
                                    v
                           Verdicts complémentaires
                                    |
                                    v
                              Rapport final
```

L'audit topologique ajoute une analyse des relations entre équipements
et des contrôles collectifs CIS/NDTS.

## 4. Organisation du projet

```text
6NLG_FINAL/
|
|-- main.py                 # Point d'entrée principal
|-- README.md               # Documentation générale
|-- requirements.txt        # Dépendances Python
|
|-- engines/                # Moteurs d'audit natifs
|   |-- netaudit.py         # Orchestrateur multivendor
|   |-- cisco/              # Intégration Cisco CIS/NDTS
|   |-- cisco_final/        # Moteur CIS Cisco IOS
|   |-- multi/              # FortiOS et Juniper
|   |-- native_archives/    # Archives natives
|
|-- topology/               # Module topologique de référence
|-- topology_replay_v1/     # Rejeu historique qualifié
|
|-- web/                    # Application Flask
|   |-- webapp_cis90_v2/    # Backend et interface
|   |-- proxy_engine/       # Moteurs d'audit proxy
|   |-- netaudit_proxy/     # Intégration des proxies
|   |-- tests/              # Tests d'intégration
|
|-- configs_test/           # Configurations de validation
|-- docs/                   # Documentation technique
|-- outputs/                # Résultats générés
|-- .venv/                  # Environnement Python local
```

Les moteurs natifs et leurs dépendances historiques sont conservés
afin de préserver leur intégrité et leur reproductibilité.

## 5. Couverture des moteurs

| Technologie | Contrôles | Référentiel |
|---|---:|---|
| Cisco IOS | 90 | CIS Cisco IOS 15 |
| FortiOS | 64 | Référentiel intégré au moteur FortiOS |
| Juniper Junos | 178 | Référentiel intégré au moteur Juniper |
| Squid | 20 | Référentiel interne de sécurité |
| NGINX | 46 | Référentiel intégré au moteur NGINX |
| **Total individuel** | **398** | Hors contrôles topologiques |

Cisco IOS comprend 87 contrôles automatisés et 3 contrôles manuels.

Le nombre de contrôles ne représente pas un pourcentage de conformité
ni une certification officielle.

## 6. Prérequis et installation

Environnement recommandé :

- Linux ou WSL Ubuntu
- Python 3
- Bash
- pip
- Environnement virtuel Python

Depuis la racine du projet :

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
```

Principales dépendances :

- Flask
- Pydantic
- TTP
- ttp-templates
- ReportLab
- PyMuPDF
- jsonschema

## 7. Point d'entrée principal

Toutes les fonctionnalités principales sont accessibles depuis main.py.

```bash
python main.py --help
```

Commandes disponibles :

| Commande | Fonction |
|---|---|
| audit | Audit individuel |
| topology | Audit topologique Cisco CIS/NDTS |
| bundle | Audit collectif à partir d'un dossier de preuves |
| web | Lancement de l'application Flask |

## 8. Audit individuel sans complémentarité

### 8.1 Cisco IOS

```bash
python main.py audit configs_test/cisco/R1.cfg \
    --vendor cisco \
    --out outputs/cisco_static
```

### 8.2 FortiOS

```bash
python main.py audit \
    engines/multi/samples_mv06c/fortigate-compliant.txt \
    --vendor fortios \
    --out outputs/fortios_static
```

### 8.3 Juniper Junos

```bash
python main.py audit \
    engines/multi/samples_mv06c/juniper-junos-compliant.txt \
    --vendor juniper \
    --out outputs/juniper_static
```

### 8.4 Squid

```bash
python main.py audit \
    configs_test/squid/SQ-C01/squid.conf \
    --vendor squid \
    --out outputs/squid_static
```

### 8.5 NGINX

```bash
python main.py audit \
    configs_test/nginx/NG-C01/nginx.conf \
    --vendor nginx \
    --out outputs/nginx_static
```

Utiliser un nouveau répertoire de sortie pour chaque exécution.

## 9. Audit avec complémentarité

Une configuration statique ne contient pas nécessairement toutes
les informations permettant de conclure sur un contrôle de sécurité.

La complémentarité permet d'exploiter des informations supplémentaires :

- Déclarations de complétude.
- Paramètres par défaut documentés.
- Informations opérationnelles.
- Attestations.
- Preuves associées à un équipement.
- Profils de laboratoire.
- Contexte topologique.

### 9.1 Cisco : audit conditionnel

```bash
python main.py audit topology/inputs/R1.cfg \
    --vendor cisco \
    --cis-mode complete \
    --declare-complete \
    --assume-ios15-defaults \
    --out outputs/cisco_complete
```

Le moteur distingue les verdicts stricts des verdicts conditionnels.

Les options de complétude et de valeurs par défaut doivent être
utilisées uniquement lorsque leurs hypothèses sont justifiées.

### 9.2 Cisco : profil complémentaire LAB

```bash
python main.py audit topology/inputs/R1.cfg \
    --vendor cisco \
    --cis-mode complete \
    --declare-complete \
    --assume-ios15-defaults \
    --lab-profile \
    topology_replay_v1/reference/R1/lab_profile_enriched.json \
    --out outputs/cisco_lab
```

Les preuves historiques peuvent expirer. Le rejeu topologique
historique constitue un mécanisme distinct de l'audit courant.

### 9.3 FortiOS : preuves complémentaires

```bash
python main.py audit \
    engines/multi/samples_mv06c/fortigate-compliant.txt \
    --vendor fortios \
    --lab-fixture fortigate-compliant \
    --evidence \
    engines/multi/evidence_mv06d/fortigate-compliant/positive \
    --device-id lab-fortigate-compliant \
    --out outputs/fortios_enriched
```

### 9.4 Juniper : preuves complémentaires

```bash
python main.py audit \
    engines/multi/samples_mv06c/juniper-junos-compliant.txt \
    --vendor juniper \
    --lab-fixture juniper-junos-compliant \
    --evidence \
    engines/multi/evidence_mv06d/juniper-junos-compliant/positive \
    --device-id lab-juniper-junos-compliant \
    --out outputs/juniper_enriched
```

Les profils LAB sont associés à des configurations de référence
précises. Ils ne doivent pas être appliqués à des configurations
arbitraires.

Pour FortiOS et Juniper, les verdicts complémentaires sont présentés
comme des candidats. Les verdicts natifs restent inchangés.

### 9.5 Squid : configuration déclarée complète

```bash
python main.py audit \
    configs_test/squid/SQ-C01/squid.conf \
    --vendor squid \
    --scope complete \
    --profile actual \
    --out outputs/squid_complete
```

### 9.6 NGINX : configuration déclarée complète

```bash
python main.py audit \
    configs_test/nginx/NG-C01/nginx.conf \
    --vendor nginx \
    --scope complete \
    --profile actual \
    --out outputs/nginx_complete
```

Les proxies disposent de deux modes de portée :

- partial : configuration potentiellement incomplète.
- complete : configuration déclarée complète.

Les profils actual et lab permettent de distinguer le contexte
d'analyse courant des hypothèses de laboratoire.

## 10. Audit topologique Cisco CIS/NDTS

L'analyse topologique permet de compléter les audits individuels
par une analyse collective de plusieurs routeurs.

```text
                  R1
                 /  \
                /    \
               R2----R3
```

Exécution complète :

```bash
python main.py topology --full \
    --out outputs/topology_complete
```

Exécution à partir des IR de référence :

```bash
python main.py topology --reference-ir \
    --out outputs/topology_reference
```

Le module topology_replay_v1 permet de reproduire les résultats
historiques d'un laboratoire synthétique sans modifier les moteurs
natifs.

Ce rejeu ne constitue pas une validation de conformité en production.

## 11. Audit collectif par bundle

```bash
python main.py bundle \
    --root engines/cisco/joint/examples \
    --case ssh_aligned_secure \
    --as-of 2026-12-15T10:05:00+01:00 \
    --out outputs/bundle_ssh
```

Le dossier de capture doit respecter le contrat d'entrée du moteur
collectif natif.

La date as-of définit le contexte temporel de l'évaluation.

## 12. Application Web

Lancer le serveur Flask :

```bash
python main.py web --port 5050
```

Accéder à :

http://127.0.0.1:5050

L'application permet de centraliser les fonctionnalités d'audit,
de consulter les résultats et d'exploiter les informations
complémentaires prises en charge par le backend.

La validation graphique complète reste distincte de la validation
des moteurs et des API.

## 13. Signification des verdicts

| Verdict | Signification |
|---|---|
| PASS | Condition de sécurité satisfaite |
| FAIL | Condition de sécurité non satisfaite |
| UNKNOWN | Informations insuffisantes pour conclure |
| MANUAL | Vérification manuelle nécessaire |
| NA / N/A | Contrôle non applicable |

Un verdict UNKNOWN ne constitue ni une conformité ni une
non-conformité démontrée.

Un verdict conditionnel dépend des hypothèses et des preuves
utilisées pendant l'évaluation.

## 14. Résultats de validation individuelle

Résultats observés sur les configurations de référence testées.

### 14.1 Audit statique

| Moteur | PASS | FAIL | UNKNOWN | NA | MANUAL |
|---|---:|---:|---:|---:|---:|
| Cisco R1 | 27 | 0 | 60 | 0 | 3 |
| FortiOS | 29 | 0 | 22 | 0 | 13 |
| Juniper | 58 | 2 | 86 | 0 | 32 |
| Squid | 0 | 0 | 20 | 0 | 0 |
| NGINX | 0 | 0 | 34 | 0 | 12 |

### 14.2 Audit enrichi ou conditionnel

| Moteur | PASS | FAIL | UNKNOWN | NA | MANUAL |
|---|---:|---:|---:|---:|---:|
| Cisco conditionnel | 40 | 15 | 17 | 15 | 3 |
| Cisco LAB enrichi | 40 | 15 | 6 | 26 | 3 |
| FortiOS LAB enrichi | 46 | 0 | 2 | 3 | 13 |
| Juniper LAB enrichi | 96 | 3 | 8 | 39 | 32 |
| Squid complete actual | 19 | 0 | 1 | 0 | 0 |
| Squid complete lab | 19 | 1 | 0 | 0 | 0 |
| NGINX complete actual | 28 | 4 | 0 | 2 | 12 |

Ces résultats dépendent des configurations, des profils et des
hypothèses sélectionnés.

### 14.3 Réduction des UNKNOWN

| Technologie | Initial | Enrichi | Après candidats positifs |
|---|---:|---:|---:|
| Cisco | 60 | 17 | 6 en LAB |
| FortiOS | 22 | 2 | 0 hypothétique |
| Juniper | 86 | 8 | 0 hypothétique |
| Squid | 20 | 1 | 0 en LAB |
| NGINX | 34 | 0 | 0 |

Pour FortiOS et Juniper, les candidats positifs issus des preuves
synthétiques ne modifient pas automatiquement les verdicts natifs.

La réduction des UNKNOWN ne signifie pas nécessairement une
augmentation de la conformité : certains contrôles deviennent FAIL.

## 15. Résultats de validation topologique

Laboratoire synthétique composé de trois routeurs Cisco.

| Référentiel | UNKNOWN avant | UNKNOWN après |
|---|---:|---:|
| CIS conditionnel collectif | 18 | 0 |
| NDTS conditionnel collectif | 27 | 0 |

Distribution finale :

| Référentiel | PASS | FAIL | NA | MANUAL | UNKNOWN |
|---|---:|---:|---:|---:|---:|
| CIS | 126 | 48 | 87 | 9 | 0 |
| NDTS | 107 | 3 | 45 | 0 | 0 |

Total : 270 évaluations CIS et 155 évaluations NDTS.

Les résultats stricts sont conservés séparément.

## 16. Tests de non-régression

```bash
cd web

PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=. \
python -m unittest \
    tests.test_integration_offline \
    tests.test_web_integration \
    tests.test_complementarity_http \
    -v

cd ..
```

Derniers résultats validés :

- 20 tests d'intégration réussis sur 20.
- 9 tests HTTP de complémentarité réussis sur 9,
  inclus dans les 20 tests d'intégration.
- 53 oracles proxy validés sur 53.
- 5 technologies exécutées via main.py.
- Qualification topologique complète réussie.
- Intégrité des moteurs natifs vérifiée.

## 17. Vérification de l'intégrité

Moteurs natifs :

```bash
(
    cd engines
    sha256sum -c --quiet ../topology/MV08_PATCHED.sha256
)
```

Topologie de référence :

```bash
(
    cd topology
    sha256sum -c --quiet SHA256SUMS
)
```

Rejeu topologique :

```bash
(
    cd topology_replay_v1
    sha256sum -c --quiet SHA256SUMS
)
```

Ne pas modifier ou supprimer les fichiers protégés par les manifestes
sans procédure de requalification.

## 18. Rapports générés

Selon le moteur et le mode d'exécution, les résultats peuvent inclure :

- audit.json
- ir.json
- diagnostics.json
- native.json
- evidence_candidates.json
- partial.json
- complete.json
- Rapports CSV
- Rapports HTML
- Manifestes d'intégrité
- Métadonnées de rejeu

Les formats disponibles dépendent du moteur natif utilisé.

## 19. Limites et précautions

- Les résultats LAB reposent sur des données synthétiques.
- La conformité sur des équipements physiques n'est pas démontrée.
- Les preuves opérationnelles peuvent expirer.
- Les configurations partielles peuvent produire des UNKNOWN.
- Les contrôles manuels nécessitent une intervention humaine.
- Les candidats complémentaires ne constituent pas automatiquement
  des verdicts de production.
- Les configurations complémentaires brutes multivendor nécessitent
  une qualification spécifique avant généralisation.
- La validation graphique complète reste à effectuer.
- La couverture SD-WAN générique ne doit pas être déduite de la
  seule qualification topologique Cisco CIS/NDTS.

## 20. Équipe du projet

### Étudiants

- Mohamed Amine Ouni
- A. Mansouri
- N. Ben Hmida

### Encadrement académique

- Slim Rekhis
- Hajer Tounsi

### Encadrement professionnel

- Rania Ben Braiek

---

SUP'COM — Projet tutoré 6NLG — 2026

NETAUDIT — Network Configuration Security Audit
