# NetAudit / CIS90 v1.0.0 — interface locale

Installer ce ZIP **à la racine de 6NLG_CIS90_PRODUCTION_FINAL**, et non dans l'ancien dossier web. Il ajoute `webapp_cis90_final` : aucun fichier du moteur, des templates TTP, des oracles ni de l'ancienne interface n'est remplacé. L'interface conserve les CSS de l'ancienne NetAudit et utilise le même parcours officiel TTP → IR que cli.normalize, avec un seul parsing. `verdicts_final.run` est le seul moteur décisionnel. Les quatre configurations sont des copies non modifiées du corpus de validation. Elles contiennent des valeurs de laboratoire ; ne pas les déployer sur un routeur réel.

## Lancement WSL
```bash
cd ~/projet-6nlg/6NLG_V2_INTEGRATION_FINALE/6NLG_CIS90_PRODUCTION_FINAL
source ../6nlg_cis90_final_independant/.venv/bin/activate
unzip -n /mnt/c/Users/LENOVO/Downloads/6NLG_INTERFACE_FINALE.zip
PYTHONPATH=. python3 -m unittest test_webapp_final_core test_webapp_final_wsgi -v
PYTHONPATH=. python3 -m webapp_cis90_final
```
Ouvrir http://127.0.0.1:5000. Arrêter l'ancienne interface si le port est occupé (Ctrl+C dans son terminal). Arrêter la nouvelle avec Ctrl+C.

## Quatre scénarios
Choisir le mode « Comparer partiel et complet », cocher la déclaration de complétude. Cocher les défauts IOS **seulement pour R03**. Les résultats attendus du mode complet se trouvent dans `configs_test_interface/references.json` (campagne WSL). Les scénarios sont synthétiques : les résultats ciblés PASS ne signifient pas que tout le routeur est conforme. Pour tester l'abstention, réimporter R03 en mode partiel sans hypothèses : les deux colonnes doivent être identiques. Les trois contrôles manuels sont séparés.

## Limites
Deux tests core exécutés localement (OK, voir journal) ; trois tests WSGI fournis mais non exécutés localement faute de Flask, Werkzeug, TTP et TTP Templates. Le test WSGI de référence comprend les quatre configurations et vérifie les distributions et empreintes IR. Les rapports HTML/CSV/JSON du core sont identiques octet pour octet à ceux du CLI sur IR04-DIAGNOSTIC ; le manifest web annonce une entrée CFG. Le test n'est pas une validation navigateur. L'interface ne collecte pas les attestations ou preuves opérationnelles : les options avancées du CLI restent disponibles. Ancien visualiseur de code et rapports NAT/PDF spécifiques non repris dans cette vue. Aucun secret reconnu n'est volontairement affiché sans redaction, mais les commandes hors périmètre et les champs libres peuvent contenir des données sensibles : utiliser uniquement des fichiers expurgés/de laboratoire. Les résultats restent en mémoire dans le navigateur ; aucun fichier n'est sauvegardé sur serveur. Ne pas exposer Flask hors localhost. 96,14 % est une concordance expérimentale sur le corpus, pas une certification.
