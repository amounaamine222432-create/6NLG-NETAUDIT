6NLG — CLI consolidé pour CIS Cisco IOS 15 v4.1.1
================================================
Installation : extraire à la racine du projet existant (V3 déjà installée).
Ce ZIP est additif. Aucun remplacement du parser, normalizer, moteur historique,
Flask ou des modules V1–V3. Il ne constitue pas une certification CIS.

PYTHONPATH=. python3 -m unittest discover -s tests_cisco_defaults -q
PYTHONPATH=. python3 -m unittest tests_integration.test_cis90_all tests_integration.test_cis90_final_targeted -q
PYTHONPATH=. python3 -m cisco_defaults.final_engine --config R-6NLG-DEFAULTS.cfg --mode both --out final_results

Le dossier de sortie ne doit pas déjà exister. --ir accepte seulement le contrat
canonique complet, PAS le JSON compact exporté par Flask. Les rapports contiennent
87 contrôles, les trois IDs manuels séparés, la comparaison historique/V1/V2/V3/final,
les origines, justifications, chemins IR, motifs de blocage et sources de défaut.
Les verdicts historiques ne sont pas un oracle indépendant. Les noms de règles
et conditions CIS sont issus du registre interne et restent à valider normativement.

Attestations (facultatif)
------------------------
Copier les modèles générés vers des noms distincts et remplir uniquement après
revue indépendante. Les modèles sont intentionnellement non approuvés. Le hash
associe les preuves à l'IR, il ne garantit pas leur authenticité.
- attestation.template.json : reviewer et evidence_reference obligatoires ;
  verified_inventory = IDs CIS dont la couverture est réellement vérifiée ;
  verified_scope = périmètres vérifiés (true/false) ; approved_exceptions = IDs
  dont l'inapplicabilité a été approuvée selon la règle CIS. Ne pas approuver
  globalement toutes les règles ni confondre absence et exception.
  Inventaires utilisés pour absences/universalité seulement en mode complete.
- operational.template.json : collected_at (ISO 8601 avec fuseau), outputs
  (sorties réelles, show version + show ip ssh et/ou show logging et/ou show
  crypto key mypubkey rsa). Contrôle de fraîcheur 24 h et du hostname. Ces tests
  ne prouvent pas à eux seuls que toutes les sorties viennent du même appareil.
  Ne pas inclure des secrets. Les sorties brutes ne sont pas exportées.
- defaults.template.json : les valeurs 120 s SSH, debugging console,
  informational trap sont documentées, mais leur applicabilité à un profil
  particulier reste à confirmer. La plateforme exacte et version doivent être
  présentes dans l'IR et correspondre au profil ; un reviewer est requis.
  Dans approvals, ajouter uniquement un ID du default_catalog.json, avec
  source_url exactement celle du catalogue, scope_reviewed=true,
  absence_verified=true et cis_effective_value_accepted=true, après revue.
  L'ID doit également figurer dans verified_inventory en mode complete.
  Aucun profil approuvé n'est fourni. Pas de défaut si valeur explicite ou
  contradiction observée. Ne pas modifier l'IR pour simuler un matériel.

Exemple de commande après collecte et revue (fichiers à créer réellement) :
PYTHONPATH=. python3 -m cisco_defaults.final_engine --config R-6NLG-DEFAULTS.cfg --mode complete --attestation attestation.json --operational operational.json --out final_verified
Ajouter --defaults defaults.json uniquement après validation documentaire exacte.

Sources Cisco :
https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/security/d1/sec-d1-cr-book/sec-cr-i3.html
https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/bsm/configuration/15-1s/bsm-troubleshooting.html

Validation locale : 351 tests résolveur + 17 tests de non-régression = 368.
Le parcours --config n'a pas été exécuté ici, car TTP est absent de l'environnement
local ; la CLI --ir a été testée. Les résultats de diagnostic ont été obtenus sur
un IR reconstitué depuis l'export compact, sans preuve de complétude réelle.
Les attestations simulées ne doivent jamais être utilisées comme preuve réelle.
Le moteur conserve les UNKNOWN justifiés et ceux dus à des prédicats non encore
revus exhaustivement. Pas de promotion automatique en production ; ni tous les
87 prédicats ni tous les défauts n'ont été indépendamment validés. En particulier,
les chevauchements VTY, l'inventaire SNMP, certaines dépendances et les règles de
routage restent à contrôler par oracles indépendants avant certification.
