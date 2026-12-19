# 6NLG — extension finale Human-in-the-Loop (moteur CIS90 v1.0.0 conservé)

Archive autonome du projet source, avec interface Flask et cinq configurations de démonstration. Ne pas écraser le dossier v1.0.0 validé. Le manifeste historique reste intact; `ADMIN_RELEASE_MANIFEST.json` couvre les fichiers de cette livraison.

## CLI
Depuis la racine extraite, activer le venv WSL existant (TTP, ttp-templates, Pydantic, Flask).

```
PYTHONPATH=. python3 -m admin_review --config R-6NLG-DEFAULTS.cfg --complete --defaults --out admin_questions
```
Le mode par défaut est partiel. `--complete` est une déclaration, non une preuve de complétude; `--defaults` requiert `--complete`. Le questionnaire dynamique couvre tous les UNKNOWN du rapport choisi, et non les trois contrôles manuels. `admin_review/question_catalog.json` inventorie les 87 contrôles. Les questions sur les scopes et commandes show sont dédupliquées. Les questions d'inventaire et notes sont individualisées. Le questionnaire peut être volumineux car il conserve un recours de revue pour chaque UNKNOWN.

Copier `admin_questions/answers_template.json` dans `answers.json`. Remplir seulement les champs utiles, à partir de `questions.json` : `reviewer`, `evidence_reference`, `scope` (booléens; omettre inconnu), `inventory` (identifiants dont la couverture a été examinée), `approved_exceptions` (identifiants dont l'exception CIS a été revue; pas de dérogation arbitraire), `outputs` (commandes exactes et sorties expurgées, y compris show version), `collected_at` (ISO 8601 avec fuseau), `notes` (identifiant et texte de revue). Ne jamais transmettre de secrets. Garder `snapshot_sha256` intact. Les notes n'alimentent aucun prédicat. Les déclarations ne sont ni authentifiées ni certifiées. Les sorties sont vérifiées selon les capacités du résolveur (hostname, fraîcheur 24h, syntaxe/faits; pas d'authenticité cryptographique de l'équipement).

```
PYTHONPATH=. python3 -m admin_review --config R-6NLG-DEFAULTS.cfg --complete --defaults --answers answers.json --out admin_after
```
`review.json` contient les rapports de référence, contextuel et opérationnel séparés, les transitions, les preuves dérivées et empreintes des sorties/notes (pas les sorties ou notes brutes), le contexte déclaré et les UNKNOWN résiduels. `comparison.csv` et `comparison.html` affichent les 87 contrôles. Conserver les réponses originales expurgées localement si une preuve documentaire est nécessaire. Les rapports ne modifient ni configuration ni IR. Une nouvelle configuration nécessite un nouveau questionnaire. Pour une itération sur le même snapshot, compléter cumulativement le même fichier de réponses et choisir un nouveau répertoire de sortie.

## Démonstration synthétique (ne pas utiliser comme attestation réelle)
`evidence/admin_review/diagnostic_answers_SYNTHETIC.json` est lié à l'IR de diagnostic. L'absence d'AUX/TTY est supposée pour le test. Le moteur produit 5 UNKNOWN->N/A (30->25) et conserve les autres décisions. Ce n'est pas une mesure sur un équipement réel. Un autre test vérifie une observation logging valide (30->29), les preuves périmées, et le refus des réponses non liées ou des verdicts directs.

## Interface
```
PYTHONPATH=. python3 -m webapp_cis90_final
```
Ouvrir http://127.0.0.1:5000, importer un CFG, choisir mode partiel ou complet déclaré et éventuellement les défauts, puis onglet **Revue administrateur**. Générer le questionnaire, répondre aux éléments disponibles, réévaluer, exporter le JSON de revue. Les résultats initiaux restent dans leur onglet. Le fichier original est retransmis pour reconstruire l'IR et vérifier son empreinte; pas de persistance serveur des réponses. Le navigateur ne doit être utilisé que localement et avec des données expurgées. La réévaluation web requiert Flask et TTP.

## Validation
```
PYTHONPATH=. python3 -m unittest discover -s tests_cisco_defaults -q
PYTHONPATH=. python3 -m unittest tests_integration.test_cis90_all tests_integration.test_cis90_final_targeted phase5_validation.test_campaign test_audit_cli test_webapp_final_core test_webapp_final_wsgi test_admin_review test_admin_review_web -v
```
Cibles : 425 + 45 = 470 tests, dont 451 de la version validée, 5 de l'interface précédente et 14 de cette extension. Localement 423/425 tests defaults réussis (2 ignorés faute de TTP), 28 autres réussis, 12 nouveaux réussis et 2 nouveaux tests web ignorés; 3 anciens tests Flask non lancés. La campagne CFG WSL et les tests web restent à confirmer pour cette livraison. Les 96,14 % sont une mesure de référence de v1.0.0, pas un nouveau résultat de cette extension.

## Limites et choix
- Couverture de questionnaire pour 87 identifiants, pas résolution automatique universelle : le moteur n'évalue automatiquement que les faits opérationnels qu'il sait déjà traiter, les scopes et les attestations d'inventaire déjà supportés. Les politiques métier ACL, inventaires détaillés SNMPv3, uRPF et autres cas complexes peuvent rester UNKNOWN malgré des notes.
- Les sorties show line et show snmp user nécessitent encore une revue de l'inventaire. Les exceptions ne s'appliquent que via les garde-fous existants du moteur.
- La v1.0.0 désactive ses inférences conditionnelles statiques lorsque des sorties opérationnelles sont fournies. Pour ne pas perdre les décisions statiques indépendantes, la comparaison de l'extension conserve le rapport contextuel et utilise, pour les règles liées aux commandes prises en charge, le verdict opérationnel ou son conflit. Les trois rapports natifs sont conservés; la comparaison enrichie est un rapport de synthèse, pas une modification du moteur ni une certification.
- Les 13 divergences de v1.0.0, les 44 scénarios historiques indisponibles et les profils Cisco partiellement validés restent documentés. Les trois contrôles manuels restent distincts.
