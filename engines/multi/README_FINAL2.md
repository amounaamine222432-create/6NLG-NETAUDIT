# MV-04-FINAL-2 — Corrélation par instance

Extension de MV04-FINAL, sans modification de son code ni du contrat RouterContractV1. 24 candidats supplémentaires (19 Juniper, 5 Fortinet), 182/197 au total. 15 restent hors évaluateurs candidats (11 non implémentés, 4 diagnostics). Ce sont des critères candidats issus des YAML TMAegis déjà archivés, pas une certification CIS ni une preuve de conformité exhaustive. La classification source de Juniper 2.1 reste incertaine.

## Rejeu
`bash run_mv04final2.sh` utilise Python et les dépendances déjà installées pour MV04-FINAL (Pydantic v2, jsonschema). Les 84 tests (dont 10 nouveaux avec sous-cas) doivent passer. Quatre captures source inchangées. Les résultats de ces quatre captures ne changent pas de verdict global : les nouvelles observations sont essentiellement partielles. Le champ `instance_observations` fournit les verdicts **locaux au critère et à l'instance**, pas une preuve de conformité globale ni opérationnelle. Les index ne contiennent pas de secrets.

## Attestation de complétude (API Python seulement)
```
from mv04final2 import evaluate
import hashlib
text = 'set system host-name R\nset system login user demo class OPS\n'
attestation = {
    'sha256': hashlib.sha256(text.encode()).hexdigest(),
    'complete_rules': ['TMA-JUNIPER-JUNOS-6.6.2'],
    'basis': 'fixture synthétique : inventaire exhaustif des comptes pour ce critère'
}
ir, diagnostics, rows = evaluate(text, attestation)
```
Une attestation est une déclaration externe de l'appelant, non une preuve automatiquement vérifiée. Le hash lie cette déclaration au texte exact ; il ne certifie ni la capture ni la vérité de la déclaration. Ne l'utiliser que pour les règles dont tous les contextes, instances, héritages et portées sont effectivement couverts. Aucun profil de complétude n'est activé pour les quatre exemples sources. Les configurations avec héritage non résolu, VDOM ou certaines instances de routage restent bloquées. Aucun N/A n'est déduit de l'absence d'une commande. Une observation incomplète reste UNKNOWN, même avec attestation. L'API n'est pas un mécanisme d'authentification ou de signature.

## Limites
Les clés configurées ne démontrent pas la négociation entre voisins ; les noms OOB ne démontrent pas l'isolation physique ; l'application d'un profil ne démontre pas l'inspection effective du trafic. Pas de résolution des groupes d'interfaces/services, des profils groupés, des règles implicites, des contextes multiples, de la validité des secrets, des licences ou de l'état opérationnel. Les listes de règles restantes sont dans `results_final2/pending.csv`. Les cas de clé chiffrée synthétique sont des tests de présence uniquement. Les verdicts des anciennes couches ne sont pas requalifiés. La vérification des PDF CIS officiels, du mapping IR complet et NDTS reste ouverte.
