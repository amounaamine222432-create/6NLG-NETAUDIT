6NLG — Phase 4: revue statique conditionnelle (CLI)

Le moteur direct de phase 3 reste intact. Le champ status conserve le verdict strict
existant (ce n'est pas une certification). conditional_status ajoute des décisions
sous hypothèses, uniquement avec --declare-complete en mode complete/both.
--assume-ios15-defaults ajoute les candidats de défaut CIS (6 booléens et EXEC
600 s) sous hypothèse de profil compatible. Aucun profil matériel n'est approuvé.
Ne pas utiliser ces options si la complétude de la configuration ou du parsing
n'est pas établie; ne jamais présenter conditional_status comme verdict vérifié.
L'IR n'est pas modifié. Aucune attestation n'est fabriquée. Les entrées externes
opérationnelles ou de défaut suspendent les inférences conditionnelles.

Installation additive après la phase 3:
  unzip -n 6NLG_PHASE4_VERDICTS_FINAL.zip
  PYTHONPATH=. python3 -m unittest tests_cisco_defaults.test_verdicts_final -v
  PYTHONPATH=. python3 -m unittest discover -s tests_cisco_defaults -q
  PYTHONPATH=. python3 -m unittest tests_integration.test_cis90_all tests_integration.test_cis90_final_targeted -q

Exécution (hypothèses explicitement déclarées, pas de preuve indépendante):
  PYTHONPATH=. python3 -m cisco_defaults.verdicts_final --config R-6NLG-DEFAULTS.cfg --mode both --declare-complete --assume-ios15-defaults --out phase4_verdict_results
Le dossier de sortie doit être inexistant. Pour une revue plus prudente, omettre
--assume-ios15-defaults; pour le chemin strict seul, omettre aussi --declare-complete.
Les JSON contiennent counts et conditional_counts. Les CSV contiennent status,
conditional_status, conditional_only, conditional_reason, conditional_source, assumptions.

Sources: CIS Cisco IOS 15 Benchmark v4.1.1 fourni, pages 13, 65, 106, 108, 110, 112;
EXEC timeout: pages 44–52 et Cisco IOS Configuration Fundamentals Command Reference:
https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/fundamentals/command/cf_command_ref/D_through_E.html
Le comportement de la forme no exec-timeout varie suivant la version et n'est pas
représenté dans l'IR: le résultat reste conditionnel. Les défauts CDP, BOOTP, PAD,
logging global, SSH restent non activés par cette phase. RSA, SNMPv3, ACL métier,
uRPF, inventaire AUX/TTY et authentification OSPF nécessitent encore une validation.
Les exceptions de routage sont conditionnelles à l'exhaustivité du parsing et de
l'inventaire; absence d'un protocole dans une configuration partielle ne suffit pas.
Les verdicts stricts hérités ne sont pas validés sémantiquement par cette phase.
Tests locaux effectués via IR reconstitué; dépendance TTP absente dans cet environnement,
parcours --config à confirmer sous WSL. Aucun changement Flask ni moteur historique.
