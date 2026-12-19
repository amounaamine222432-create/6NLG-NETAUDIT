# NetAudit A7 — interface unique
Installation additive dans 6NLG_ROUTEURS_FINAL_COMPLET. Le template commun est dérivé de webapp_cis90_v2/templates/index.html fourni, avec le CSS et le JS Cisco d'origine. Aucun remplacement du code Cisco. Le launcher sélectionne ce template par ChoiceLoader. La sélection constructeur recharge le même endpoint / (paramètre vendor), sans autre page ni autre menu. Les routes /api/stage et /api/fusion Cisco restent intactes. Huawei utilise les workers existants dans HUAWEI_VRP : huawei_a7_normalize.py et run_huawei_a6.py. Le choix Huawei comporte un bouton audit après normalisation. Réaudit limité aux compléments de politique A6, pas de fusion technique. Les preuves et les attestations ne sont pas certifiées. Le code-source existant reste celui de Cisco. Exports Huawei : JSON et rapport HTML consolidé imprimable en PDF via navigateur, pas cinq rapports distincts ni PDF serveur. La source brute Huawei n'est pas affichée/exportée ; les résultats normalisés peuvent contenir des données sensibles. La portée déclarée ne valide pas la complétude. Détection de constructeur heuristique, pas exhaustive. Usage local monoposte, loopback seulement. Données brutes Huawei conservées temporairement sur disque privé pendant le job, supprimées au prochain upload de la session, après expiration lors d'une requête Huawei, ou à l'arrêt normal ; arrêt brutal peut laisser des fichiers. Ne pas déployer publiquement. Un seul réaudit par job.

## WSL
Depuis la racine Cisco, décompresser avec unzip -n. Activer le venv partagé, puis :
```
export HUAWEI_ROOT="$HOME/projet-6nlg/HUAWEI_VRP"
PYTHONPATH=. python3 -m unittest -v test_netaudit_unified_a7
PYTHONPATH=. python3 launch_netaudit_unified.py --huawei "$HUAWEI_ROOT" --port 5050
```
Ouvrir http://127.0.0.1:5050/. Arrêter l'ancien serveur avant. Pour revenir à Cisco seul utiliser son ancien launcher ; aucun fichier original modifié. Tests locaux effectués : compilation Python, syntaxe Node, rendu Jinja des deux branches. Flask et TTP indisponibles dans le conteneur de préparation : tests d'intégration WSL non exécutés ici.
