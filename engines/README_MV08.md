# MV08 — consolidation additive
Python 3.10+, Pydantic 2, TTP et ttp-templates pour Cisco natif. Utiliser l'environnement WSL déjà qualifié. Aucun téléchargement automatique.

`bash run_mv08.sh` rejoue 295 tests historiques, 5 tests d'orchestration, 4 fixtures multiconstructeurs, un audit Cisco statique, un audit conjoint et 30 assertions CLI. Le gate est ciblé, pas une qualification exhaustive. Les archives VPN et CIS historiques sont conservées dans native_archives, non rejouées par ce lanceur.

`python netaudit.py config fichier.cfg --out nouveau_dossier` : détection conservative, audit STRICT (Cisco partial). Junos set et FortiOS config seulement. Les profils LAB sont opt-in (`--lab-fixture NOM`) et exigent les octets exacts du corpus. Les preuves Juniper/Fortinet (`--evidence DOSSIER --device-id ID`) produisent des candidats séparés.

`python netaudit.py bundle --root cisco/joint/examples --case ssh_aligned_secure --as-of 2026-12-15T10:05:00+01:00 --out nouveau_dossier` : audit conjoint Cisco natif MV07-FIX, sans topologie mixte. Les moteurs CIS du mode statique SNMP FINAL et du mode conjoint sont conservés séparément; leur équivalence exhaustive n'est pas démontrée. Le VPN final reste disponible via son lanceur historique, pas de nouvelle API VPN autonome.

JSON, CSV, HTML communs; les verdicts natifs restent accessibles. NA est un alias de NOT_APPLICABLE; NO_INSTANCE reste distinct. Pas de taux global de conformité. Les contrats IR natifs restent séparés pour NDTS; le contrat statique RouterContractV1 Cisco/Juniper/Fortinet est identique octet par octet. Ne pas partager les rapports réels sans contrôle des secrets; les dossiers peuvent contenir des captures et des données sensibles.

Validation locale: 295/295 tests historiques et 5/5 tests wrapper; 484 verdicts LAB identiques. TTP absent localement, Cisco natif et le lanceur WSL restent à vérifier. Flask non inclus.
