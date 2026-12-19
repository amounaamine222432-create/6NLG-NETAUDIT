# NetAudit CIS90 V2 — Rapports HTML synthétiques

L'ancien rapport `6nlg_rapport.html` a servi de référence graphique (couverture bleu nuit/turquoise, cartes KPI, fiche équipement, tableaux techniques et impression A4).

Les deux exports HTML utilisent **uniquement** les sorties du nouveau pipeline :

- Parsing TTP : familles reconnues, règles TTP les plus fréquentes, nombre d'enregistrements, numéros de lignes non reconnues (sans leur contenu potentiellement sensible).
- Normalisation IR : équipement, interfaces/adresses, état administratif, routage OSPF/BGP/EIGRP/RIP, lignes VTY, SSH, AAA, SNMP, NTP, syslog, ACL et nombre de règles NAT.

Les exports `parsing_json` et `ir_json` restent disponibles et inchangés; les noms des endpoints `/reports/<token>/parsing_html` et `/reports/<token>/ir_html` sont conservés. Les rapports d'audit CIS90 et des failles ne changent pas.

Une donnée absente n'est jamais présentée comme conforme. Les secrets ne sont pas introduits dans le résumé : uniquement une liste blanche de champs non sensibles est reprise dans les tableaux. La vue des lignes non reconnues omet volontairement le texte CLI.

## Installation / vérification WSL

```bash
unzip -o /mnt/c/Users/LENOVO/Downloads/6NLG_CIS90_RAPPORTS_HTML_RESUMES_V2.zip
PYTHONPATH=. python -m unittest tests_integration.test_cis90_web_v2 -v
PYTHONPATH=. python -m unittest discover -s tests_integration -p 'test_*.py' -q
PYTHONPATH=. python -m webapp_cis90_v2
```

Réimporter la configuration, télécharger **Résumé HTML du parsing** et **Résumé HTML de la normalisation**, puis ouvrir ces deux fichiers et utiliser `Ctrl+P` pour exporter en PDF. L'évaluation de conformité demeure la responsabilité du moteur CIS90 distinct.
