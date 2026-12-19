# 6NLG — Phase 3 documentaire dynamique

Correctif à extraire à la racine de 6NLG_ROUTEURS_FINAL_COMPLET **après** 6NLG_INTERFACE_CONDITIONNEL_FINAL.zip. Aucun changement des modules du moteur CIS90, du parser ou de l'IR. Sauvegarder l'interface avant extraction.

Le plan documentaire dérive exclusivement des UNKNOWN du rapport conditionnel de l'analyse courante. Les demandes communes sont dédupliquées; les demandes de revue par règle restent individuelles. Le modèle JSON v2 comporte les empreintes CFG, IR et rapport natif et les hypothèses. Un document v1 n'est pas accepté par le nouvel import web. Les réponses sont déclaratives, non authentifiées. L'empreinte ne prouve pas l'authenticité d'une preuve. Les notes et certaines sorties sont destinées à la revue humaine, pas à une décision automatique. Ne pas inclure de secrets.

## Préparer les cinq modèles sur WSL

`PYTHONPATH=. python campagne_phase3.py --out phase3_preparation`

Pour vérifier également la parité avec la campagne précédente, ajouter `--reference campagne_finale_5_configs/audits` si ce dossier existe.

Remplir les modèles de `phase3_preparation/documents/` en dehors de l'application, sans modifier les empreintes ni les hypothèses, après avoir consulté les rapports HTML de `requirements/`. Les champs absents restent inconnus. Relancer:

`PYTHONPATH=. python campagne_phase3.py --documents phase3_preparation/documents --out phase3_evaluation`

Les cinq documents sont nécessaires pour cette campagne. Un modèle vide est autorisé mais ne fournit aucune preuve et doit laisser les verdicts inchangés. Sorties: synthèse CSV/JSON/HTML, comparaison des 435 règles, cinq rapports enrichis.

## Une configuration quelconque

`PYTHONPATH=. python -m admin_review.dynamic_cli --config R-6NLG-DEFAULTS.cfg --complete --defaults --out doc_R00`

`PYTHONPATH=. python -m admin_review.dynamic_cli --config R-6NLG-DEFAULTS.cfg --complete --defaults --document doc_R00/document.json --out review_R00`

## Interface originale

`PYTHONPATH=. python -m webapp_cis90_v2` (port 5050). Choisir la portée, lancer l'analyse, télécharger le rapport des informations manquantes HTML et le modèle JSON, importer le modèle renseigné. La vue enrichie conserve les autres vues.

## Validation

`PYTHONPATH=. python -m unittest test_phase3_dynamic test_admin_review test_legacy_document test_legacy_modes -v`

Le jeu de références joint a été dérivé des cinq rapports CLI archivés après contrôle des 30 empreintes des rapports et des cinq CFG. Pas de nouvelle exécution des CFG dans ce mode. L'exemple R00 est synthétique; le résultat est exécuté sur l'IR de diagnostic identique au rapport archivé. Flask et TTP indisponibles localement; tester les parcours web et la campagne CFG sous WSL.
