# Module Cisco NDTS

Facade d'acces aux moteurs NDTS natifs.

## Architecture native

- P2 : parsing des captures CLI.
- P3 : normalisation et consolidation Network IR.
- P4 : resolution et qualification des preuves.
- P5 : pipeline et evaluation NDTS.
- P6 : qualification des moteurs.

## Sources natives

Les archives restent dans :

../joint/engines/

Les moteurs natifs ne sont ni modifies ni dupliques.

## Integration CIS

L'orchestrateur joint consolide 90 controles CIS
et 110 regles NDTS.

Les verdicts natifs et les preuves sont conserves.

## Complementarite topologique

L'adaptateur TTP/IR vers NDTS reste dans :

topology_replay_v1/adapter.py

La qualification topologique est synthetique et
ne constitue pas une preuve de conformite reelle.

## Points d'entree

python -m engines.cisco.ndts.runner check

python -m engines.cisco.ndts.runner bundle --help

python -m engines.cisco.ndts.runner topology --help

Le point d'entree utilisateur final reste main.py.
