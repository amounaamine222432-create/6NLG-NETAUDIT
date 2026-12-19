6NLG — correctif ciblé phase 5, à installer après 6NLG_PHASE5_CORRECTION_FINALE.zip.

Le moteur CLI reste cisco_defaults.verdicts_final. Le corpus et les oracles phase5_validation sont inchangés. Aucune activation Flask ou production.

Corrections : résolution conditionnelle des associations EIGRP IPv4 classique/nommé et RIPv2 par interface/processus/réseau, références des key chains, présence des clés et secrets (aucune valeur de secret exportée), héritage AF default, retrait explicite. Les modes IPv6, VRF, topologies avancées, voisins statiques EIGRP et inventaires non démontrés restent hors périmètre. Le résultat est conditionnel à la configuration et au parsing déclarés exhaustifs, pas à une preuve de voisinage opérationnel. Ne pas considérer les hypothèses comme des attestations.

Extension additive du contrat IR : routing.rip[].version et routing.rip[].address_families[].version (1, 2 ou null). La valeur est capturée seulement dans le contexte RIP ; no version retire la valeur sans deviner le défaut. Les anciens IR restent lisibles, mais l'empreinte canonique des documents RIP peut changer ; recalculer les attestations à partir du nouvel IR, sans réutiliser les anciennes. Le JSON Schema statique est synchronisé avec le modèle Pydantic. Les templates TTP et le normaliseur reconnaissent aussi les quatre types de traps SNMP du benchmark (authentication linkup linkdown coldstart) ; une liste partielle ou un retrait typé ne prouve pas l'état global.

1.1.5 : résolution conditionnelle AAA sur TTY observées. 1.2.5 : ACL entrante IPv4 référencée/non vide sur VTY ; la politique d'autorisation de l'ACL (1.2.4) reste distincte. 2.2.3/5 : interprétation conditionnelle du niveau exact indiqué dans les titres CIS, pas de seuil implicite ; choix de projet à confirmer. Les conflits de plages VTY et les preuves opérationnelles absentes (RSA/uRPF) restent indéterminés. Le cas R10-CONFLICTS attend FAIL pour private (1.5.2) alors que le CFG contient public : cet oracle est laissé intact pour la comparabilité. Ne pas déduire private d'une chaîne public.

Installation depuis la racine du projet WSL : sauvegarder cisco_defaults, normalizer, schemas, templates et tests_cisco_defaults ; unzip -o du correctif. Les fichiers existants inclus sont volontairement remplacés.

Tests locaux : 18 nouveaux tests collectés, 16 réussis, 2 ignorés (TTP/ttp_templates absents). 425 tests Cisco Defaults collectés, 423 réussis, 2 ignorés ; 22 autres tests réussis. Au total 447 tests collectés, 445 réussis, 2 ignorés. La campagne IR d'origine : 50/50 concordances conditionnelles, 4 cas, 0 erreur. Les 14 attentes routage passent sur un IR synthétique distinct ; les tests de normalisation utilisent des captures synthétiques. Les deux tests CFG réels inclus doivent passer sous WSL avant de relancer la campagne. Aucune mesure des 337 comparaisons post-correctif n'est revendiquée.

Commandes WSL :
PYTHONPATH=. python3 -m unittest tests_cisco_defaults.test_phase5_routing_completion -v
PYTHONPATH=. python3 -m unittest discover -s tests_cisco_defaults -q
PYTHONPATH=. python3 -m unittest tests_integration.test_cis90_all tests_integration.test_cis90_final_targeted phase5_validation.test_campaign -q
PYTHONPATH=. python3 phase5_validation/run.py --suite all --out phase5_routing_completed_results

Le seuil de 95 % est un objectif non garanti. Les anciens oracles ne constituent pas une certification indépendante. 44 scénarios historiques sans source restent exclus.
