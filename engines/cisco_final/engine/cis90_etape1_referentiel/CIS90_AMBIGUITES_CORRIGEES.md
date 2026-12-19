# CIS90 — Clarifications sémantiques pré-moteur

**10 règles précisées. Aucune preuve d’exécution du moteur n’est revendiquée.**

## 1.2.9 — Set 'exec-timeout' to less than or equal to 10 minutes 'line vty' (Automated) 

- PASS proposé : Toutes VTY effectives: 1 <= idle_timeout_seconds <= 600
- FAIL proposé : Au moins une VTY effective avec timeout=0 ou >600
- UNKNOWN : Valeur implicite 10 min non représentée ou plage VTY incomplète
- Preuves : Configuration VTY effective; show line vty si valeur implicite
- Réserve : La recommandation 1.2.10 a le même titre et la même procédure source; conserver deux identifiants séparés, ne pas compter deux preuves distinctes.

## 1.2.10 — Set 'exec-timeout' to less than or equal to 10 minutes 'line vty' (Automated) 

- PASS proposé : Valeur effective idle <=600 et >0 pour chaque VTY, confirmée y compris cas par défaut
- FAIL proposé : Une VTY effective prouvée avec timeout=0 ou >600
- UNKNOWN : running-config omet exec-timeout 10 ou sortie show line vty manquante
- Preuves : show line vty <numéro> | begin Timeout; étendue des VTY couvertes
- Réserve : Doublon textuel présent dans ce référentiel CIS extrait; validation indépendante de la correspondance à la version officielle nécessaire.

## 1.5.1 — Set 'no snmp-server' to disable SNMP when unused (Automated)

- PASS proposé : SNMP non utilisé ET agent opérationnel explicitement désactivé
- FAIL proposé : SNMP déclaré inutilisé mais agent encore actif
- UNKNOWN : Usage SNMP ou état de show snmp community inconnu
- Preuves : Politique métier SNMP utilisé/non utilisé; show snmp community: SNMP agent not enabled

## 1.5.2 — Unset 'private' for 'snmp-server community' (Automated)

- PASS proposé : Aucune communauté effective classée 'private'
- FAIL proposé : Au moins une communauté effective classée 'private'
- UNKNOWN : Identifiant masqué sans classification public/private, source partielle
- Preuves : weak_default_kind renseigné à la normalisation depuis token redacted

## 1.5.3 — Unset 'public' for 'snmp-server community' (Automated)

- PASS proposé : Aucune communauté effective classée 'public'
- FAIL proposé : Au moins une communauté effective classée 'public'
- UNKNOWN : Identifiant masqué sans classification public/private, source partielle
- Preuves : weak_default_kind renseigné à la normalisation depuis token redacted

## 2.1.1.1.4 — Set 'seconds' for 'ip ssh timeout' (Automated)

- PASS proposé : Timeout SSH effectivement configuré conformément au seuil approuvé
- FAIL proposé : Timeout démontré supérieur au seuil approuvé ou SSH sans réglage requis
- UNKNOWN : Valeur effective ou seuil normatif indisponible
- Preuves : show ip ssh; Valeur exacte configurée; Seuil de politique retenu
- Réserve : La remédiation CIS montre 60 s comme EXEMPLE; l'extrait Audit ne fixe pas un maximum explicite. Ne pas codifier <=60 comme règle CIS sans revue.

## 2.1.1.1.5 — Set maximimum value for 'ip ssh authentication-retries' (Automated) . 98

- PASS proposé : Retries SSH effectifs conformes au seuil approuvé
- FAIL proposé : Retries connus supérieurs au maximum approuvé
- UNKNOWN : Valeur effective ou seuil approuvé absent
- Preuves : show ip ssh; Seuil max de politique retenu
- Réserve : La remédiation CIS montre 3 comme EXEMPLE; ne pas transformer 3 en seuil normatif sans confirmation.

## 2.4.1 — Create a single 'interface loopback' (Automated)

- PASS proposé : Au moins une Loopback est déclarée et possède une adresse IPv4 effective
- FAIL proposé : Aucune Loopback adressée dans configuration complète
- UNKNOWN : Loopback présente sans adresse observable ou show ip int brief absent
- Preuves : show ip int brief | incl Loopback; adresse IPv4 sur interface loopback
- Réserve : Le titre dit 'single'; Audit vérifie une Loopback adressée, sans interdire explicitement plusieurs. Ne pas sanctionner plusieurs Loopbacks par défaut.

## 3.1.3 — Set 'no interface tunnel' (Automated)

- PASS proposé : Aucune interface Tunnel présente dans inventaire opérationnel complet
- FAIL proposé : Au moins une interface Tunnel réellement définie
- UNKNOWN : Inventaire de configuration ou d interfaces incomplet
- Preuves : show ip int brief | incl tunnel; inventaire interfaces exhaustif
- Réserve : Le seul running-config peut être insuffisant pour reproduire la commande Audit.

## 3.3.4.1 — Set 'neighbor password' (Automated)

- PASS proposé : Chaque voisin BGP effectivement applicable a un secret configuré directement ou hérité sans négation
- FAIL proposé : Au moins un voisin applicable sans authentification, preuve complète
- UNKNOWN : Peer-group non résolu, héritage ambigu, voisin partiel ou secret non observable
- Preuves : show run | sec router bgp; authentication.secret_configured; héritage group
- Réserve : La remédiation précise 'where feasible'; la faisabilité organisationnelle n'est pas déductible du seul IR.

## Gate avant moteur

La formalisation est cohérente, mais le gate sémantique reste bloqué tant que seuils, preuves opérationnelles et tests attendus indépendants ne sont pas vérifiés.
