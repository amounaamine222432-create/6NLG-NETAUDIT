# NetAudit — mise à jour deux phases

Patch à extraire dans le dossier existant `6NLG_ROUTEURS_FINAL_COMPLET` après installation du moteur de fusion V2. Aucun changement des moteurs TTP, IR, CIS90 ou fusion. Conserver l'environnement virtuel WSL existant.

1. Sauvegarder `webapp_cis90_v2` et extraire le ZIP.
2. `PYTHONPATH=. python3 -m unittest test_netaudit_two_phases test_config_merger test_config_merger_v2 test_applicabilite_generale test_fusion_cli_scope -v`
3. `PYTHONPATH=. python3 -m webapp_cis90_v2` puis ouvrir http://127.0.0.1:5050 et actualiser avec Ctrl+F5.
4. Importer `examples_netaudit/initial.cfg`, choisir extrait partiel et lancer. Consulter les vues source, parsing, IR et audit. Lire le message administrateur et télécharger le rapport.
5. Importer `examples_netaudit/supplement.cfg`, confirmer même équipement et même instantané ; laisser la complétude finale décochée pour isoler l'effet de fusion. Vérifier le sélecteur Initiale / Supplémentaire / Fusionnée, les transitions et le ZIP de rapports.
6. Refaire avec `examples_netaudit/conflict.cfg` : blocage attendu, aucun audit final. Les rapports initiaux et du complément restent accessibles.

La phase 1 utilise le moteur contextuel existant avec defaults=False. La phase 2 analyse le complément séparément, fusionne les CFG originales puis réexécute TTP, IR et le même audit sans defaults. La complétude initiale et finale sont des déclarations distinctes ; si elles diffèrent, le gain ne peut pas être attribué à la fusion seule. Aucun import JSON de verdicts, ancienne route /api/review supprimée. Les anciennes bibliothèques conditionnelles et documentaires restent sur disque pour préserver les acquis ; aucune IA utilisée.

Les fichiers bruts sont retransmis depuis le navigateur pour la fusion, sans stockage applicatif persistant ; leur empreinte lie la fusion au premier audit. Seuls les rapports expurgés sont conservés temporairement dans le serveur (30 min, au plus 20 entrées ; session limitée aux 10 derniers identifiants). Télécharger les rapports avant expiration. Ne pas transmettre de secrets ; les filtres existants ne garantissent pas l'expurgation des syntaxes inconnues. Utiliser localement, pas en production. Un fichier CFG ne démontre pas à lui seul un état opérationnel, une absence physique, ni la complétude de l'équipement. Les informations non résolubles par CFG restent UNKNOWN et les preuves complémentaires sont signalées pour revue séparée.

Validation locale : 54 tests réussis, 8 tests Flask/TTP ignorés faute de dépendances ; syntaxe Python et JavaScript vérifiée. Les tests Web réels sont à effectuer sous WSL. Les anciens tests Web portant sur l'import JSON et les modes historiques ne décrivent plus le parcours attendu ; utiliser la nouvelle suite. Aucun test en navigateur réel réalisé dans cet environnement.
