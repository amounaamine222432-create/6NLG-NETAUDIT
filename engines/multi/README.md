# MV-03 — Adaptateurs statiques initiaux

Deux parsers originaux : JunOS `display set` et FortiOS `config/edit/set/next/end`. Le modèle et schéma RouterContractV1 sont copiés sans modification de MV-01. Aucun moteur Cisco, CIS ou NDTS n'est modifié. La seconde IR `network-ir/0.2` est fournie en exemple, mais aucun adaptateur vers ce format n'est encore implémenté.

`bash run_mv03.sh` (Python avec pydantic 2 et jsonschema). Pour un fichier : `python mv03.py config.txt --out results/mon-routeur`. Les diagnostics sont séparés du contrat : références de lignes, champs partiels, commandes non mappées et erreurs. Les valeurs nulles restent indéterminées, les listes renseignées ne prouvent pas l'exhaustivité. Aucun verdict n'est produit. Les sorties peuvent contenir des informations réseau sensibles ; ne pas les publier.

Limites : JunOS hiérarchique, apply-groups/héritage, FortiOS VDOM, politiques firewall, NAT, VPN avancé, BGP/OSPF avancés et valeurs par défaut non couverts intégralement. Les diagnostics ne constituent pas une qualification des preuves. Les exemples TMAegis sont synthétiques ; conformes/nonconformes sont leurs noms sources, pas une certification. Aucun test physique. Aucun test de non-régression Cisco complet ici.

Les huit templates TextFSM proviennent de NTC Templates (Apache 2.0, licence jointe). `python operational.py TEMPLATE CAPTURE --out records.json` requiert textfsm, non disponible lors du test local ; pas encore de mapping opérationnel ni de qualification. Les parsers statiques sont originaux, sans incorporation du code GPL Configuration Auditor. Les échantillons proviennent de TMAegis (MPL 2.0, licence jointe). Les contrats proviennent du projet NetAudit.
