# NetAudit CIS90 V2 — Un seul rapport technique HTML

Ce correctif remplace les deux téléchargements HTML de parsing et d'IR par **un seul rapport technique** dans le style graphique NetAudit historique (`6nlg_rapport.html`).

Le rapport contient dans le même document :

1. En-tête de l'équipement, synthèse et couverture du parsing TTP.
2. Familles et règles TTP reconnues, lignes non reconnues (numéros seulement).
3. Interfaces, adressage IPv4 et états administratifs.
4. Routage statique, EIGRP, OSPF, RIP, BGP et ISIS.
5. Gestion distante, VTY, transports, AAA, SNMP, NTP et Syslog.
6. ACL et NAT.
7. **Commandes IOS classées par famille** avec numéros de ligne, reliées aux enregistrements TTP.

Les commandes sont lues à partir de la configuration **déjà expurgée** et soumises à un masquage supplémentaire pour les instructions pouvant contenir des secrets. Les lignes non reconnues ne sont pas reproduites dans ce rapport. Les rapports d'audit CIS90 et des failles restent indépendants et inchangés.

Les exports JSON de parsing et d'IR restent séparés. Le nouvel export est accessible sous `/reports/<token>/technical_html`. Les anciens endpoints `parsing_html` et `ir_html` restent acceptés pour les liens existants, mais ne sont plus proposés comme deux fichiers distincts dans la nouvelle interface.

## Installation et validation WSL

```bash
unzip -o /mnt/c/Users/LENOVO/Downloads/6NLG_CIS90_RAPPORT_HTML_UNIFIE_COMMANDES.zip
PYTHONPATH=. python -m unittest tests_integration.test_cis90_web_v2 -v
PYTHONPATH=. python -m unittest discover -s tests_integration -p 'test_*.py' -q
PYTHONPATH=. python -m webapp_cis90_v2
```

Réimporter la configuration, télécharger **Rapport HTML unique · Parsing + IR + commandes**. Ouvrir le document pour contrôler les sections et utiliser `Ctrl+P` pour sauvegarder en PDF.

Les vérifications locales de syntaxe Python et JavaScript sont passées. Les tests d'intégration Flask nécessitent encore leur exécution dans le `.venv` WSL du projet.
