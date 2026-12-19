# NetAudit — CLI NDTS sur trois CFG originaux

8 cas synthétiques: trois CFG d'origine, dérive SSH, absence SHOW SSH, trois variantes sans en-tête. Les octets CFG sont conservés. Aucun lien réseau réel n'est supposé. Les oracles ciblent des instances NDTS, pas les 110 verdicts globaux.

Exécution: bash run_cli.sh. Dépendance: paquet P6-C déjà installé, environnement CIS fonctionnel. Les résultats sont exportés même si les assertions divergent.

La validation locale a utilisé le vrai NDTS sur les captures et un IR CIS synthétique séparé (mode --ndts-only); le CIS sur CFG doit être rejoué dans WSL. Le rapport first_pass contient 7 divergences d'interface; les en-têtes non reconnus empêchent la qualification. Deux variantes sans en-tête ont été validées; la troisième n'a pas été terminée dans la limite de temps locale. Ne pas modifier les oracles pour masquer ces écarts. Aucun moteur modifié. Les captures SHOW sont fictives, pas des mesures IOS.
