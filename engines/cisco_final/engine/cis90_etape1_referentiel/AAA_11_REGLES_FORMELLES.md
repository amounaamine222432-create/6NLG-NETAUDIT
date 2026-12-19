# CIS90 — Étape 1B : spécification sémantique AAA (11 contrôles)

**Statut : spécification à revoir, non exécutable.** Aucun verdict CIS n'est produit.

La présence textuelle exigée par CIS et les vérifications additionnelles de dépendances 6NLG sont identifiées séparément.
Toute configuration partielle ou référence inconnue reste `UNKNOWN`; ne pas transformer `None` en `False`.

## 1.1.1 — Enable 'aaa new-model' (Automated)

**Champs IR :** `system.aaa.enabled`

- **PASS proposé :** PASS si enabled=true, dernière définition applicable aaa new-model
- **FAIL (contraire) :** FAIL si enabled=false, notamment no aaa new-model
- **Absent complet :** FAIL si AAA explicitement absent et configuration complète
- **Partiel/indéterminé :** UNKNOWN: preuve insuffisante; ne pas assimiler null à false ou [] à absence certaine
- **Attention :** Respecter la dernière commande effective et le contexte global.

## 1.1.2 — Enable 'aaa authentication login' (Automated)

**Champs IR :** `system.aaa.enabled`, `system.aaa.authentication_method_lists`

- **PASS proposé :** PASS si au moins une liste service=login, local_setting=configured et méthodes non vides est présente avec AAA actif
- **FAIL (contraire) :** FAIL si toutes les listes login sont removed, vides ou AAA désactivé
- **Absent complet :** FAIL si aucune liste login et configuration complète
- **Partiel/indéterminé :** UNKNOWN: preuve insuffisante; ne pas assimiler null à false ou [] à absence certaine
- **Dépendance 6NLG :** Si method=group avec référence nommée: vérifier groupe AAA et serveurs déclarés; protocole group radius/tacacs distinct d'un nom.
- **Attention :** La simple présence de la commande répond au test textuel CIS; la résolution des serveurs constitue une vérification 6NLG distincte.

## 1.1.3 — Enable 'aaa authentication enable default' (Automated)

**Champs IR :** `system.aaa.enabled`, `system.aaa.authentication_method_lists`

- **PASS proposé :** PASS si service=enable et name=default, local_setting=configured, méthodes non vides, AAA actif
- **FAIL (contraire) :** FAIL si enable default supprimé, sans méthodes utilisables, ou AAA désactivé
- **Absent complet :** FAIL si aucune liste enable default avec configuration complète
- **Partiel/indéterminé :** UNKNOWN: preuve insuffisante; ne pas assimiler null à false ou [] à absence certaine
- **Dépendance 6NLG :** Vérifier séparément tout groupe AAA référencé; ne pas confondre authentication enable avec authentication login.
- **Attention :** La vérification de dépendance est une exigence de cohérence 6NLG supplémentaire.

## 1.1.4 — Set 'login authentication for 'line con 0' (Automated)

**Champs IR :** `system.management.lines`, `system.aaa.authentication_method_lists`

- **PASS proposé :** PASS si chaque ligne console applicable comporte authentication.method=aaa et référence une liste login configurée (ou default implicite prouvé)
- **FAIL (contraire) :** FAIL si console présente avec méthode locale/line_password, liste absente ou supprimée
- **Absent complet :** FAIL si console présente sans login authentication en configuration complète
- **Partiel/indéterminé :** UNKNOWN: preuve insuffisante; ne pas assimiler null à false ou [] à absence certaine
- **Dépendance 6NLG :** Résoudre method_list dans les listes service=login; résolution absente du helper VTY existant pour console.
- **Attention :** Le nom IOS 'con 0' peut être normalisé en 'console'; examiner tous les blocs console effectifs.

## 1.1.5 — Set 'login authentication for 'line tty' (Automated)

**Champs IR :** `system.management.lines`, `system.aaa.authentication_method_lists`

- **PASS proposé :** PASS si chaque ligne TTY applicable utilise une liste login AAA configurée
- **FAIL (contraire) :** FAIL si TTY applicable utilise une autre méthode ou une référence login non déclarée
- **Absent complet :** UNKNOWN si aucune ligne TTY n'est observée sans preuve d'applicabilité; N/A seulement si absence matérielle établie
- **Partiel/indéterminé :** UNKNOWN: preuve insuffisante; ne pas assimiler null à false ou [] à absence certaine
- **Dépendance 6NLG :** Résoudre les listes login pour chaque TTY; ne pas utiliser effective_vty pour TTY.
- **Attention :** Le périmètre des lignes TTY doit être explicitement déterminé; l'absence de TTY n'implique pas automatiquement PASS.

## 1.1.6 — Set 'login authentication for 'line vty' (Automated)

**Champs IR :** `system.management.lines`, `system.aaa.authentication_method_lists`

- **PASS proposé :** PASS si toutes les VTY effectives couvertes ont authentication.method=aaa avec liste login résolue
- **FAIL (contraire) :** FAIL si une VTY effective omet la sélection AAA, référence une liste supprimée/manquante ou utilise une autre méthode
- **Absent complet :** FAIL si VTY déclarées sans login authentication et configuration complète
- **Partiel/indéterminé :** UNKNOWN: preuve insuffisante; ne pas assimiler null à false ou [] à absence certaine
- **Dépendance 6NLG :** Utiliser dependencies.management.effective_vty; gérer plages VTY superposées, la dernière redéfinition et statut RESOLVED/MISSING/UNKNOWN.
- **Attention :** Le contrôle doit couvrir les VTY effectives, pas seulement la présence d'une seule ligne login authentication.

## 1.1.7 — Set 'aaa accounting' to log all privileged use commands using 'commands 15' (Automated)

**Champs IR :** `system.aaa.accounting_method_lists`

- **PASS proposé :** PASS si existe service=commands, privilege_level=15, local_setting=configured, accounting_mode=start-stop|stop-only|wait-start et méthodes valides
- **FAIL (contraire) :** FAIL si seulement niveau différent de 15, mode none, liste removed ou groupe manifestement manquant
- **Absent complet :** FAIL si aucune liste accounting commands 15 en configuration complète
- **Partiel/indéterminé :** UNKNOWN: preuve insuffisante; ne pas assimiler null à false ou [] à absence certaine
- **Dépendance 6NLG :** Pour method=group, résoudre le nom du groupe AAA et ses serveurs; distinguer sélecteur radius/tacacs.
- **Attention :** Les modes exacts admis doivent être rapprochés des commandes Audit et de la politique projet.

## 1.1.8 — Set 'aaa accounting connection' (Automated)

**Champs IR :** `system.aaa.accounting_method_lists`

- **PASS proposé :** PASS si service=connection, local_setting=configured, accounting_mode approprié et destination d'accounting définie
- **FAIL (contraire) :** FAIL si service=connection supprimé, mode none ou destination explicitement invalide
- **Absent complet :** FAIL si aucune liste accounting connection dans configuration complète
- **Partiel/indéterminé :** UNKNOWN: preuve insuffisante; ne pas assimiler null à false ou [] à absence certaine
- **Dépendance 6NLG :** Contrôler les références de groupes et de serveurs AAA pour la méthode utilisée.

## 1.1.9 — Set 'aaa accounting exec' (Automated)

**Champs IR :** `system.aaa.accounting_method_lists`

- **PASS proposé :** PASS si service=exec, local_setting=configured, mode non none et méthode exploitable
- **FAIL (contraire) :** FAIL si toutes les listes exec sont removed, none ou ont des références invalides
- **Absent complet :** FAIL si aucune liste accounting exec en configuration complète
- **Partiel/indéterminé :** UNKNOWN: preuve insuffisante; ne pas assimiler null à false ou [] à absence certaine
- **Dépendance 6NLG :** Contrôler la résolution des groupes et serveurs AAA utilisés.

## 1.1.10 — Set 'aaa accounting network' (Automated)

**Champs IR :** `system.aaa.accounting_method_lists`

- **PASS proposé :** PASS si service=network, local_setting=configured, mode non none et méthode exploitable
- **FAIL (contraire) :** FAIL si listes network removed, none ou seulement références invalides
- **Absent complet :** FAIL si aucune liste accounting network en configuration complète
- **Partiel/indéterminé :** UNKNOWN: preuve insuffisante; ne pas assimiler null à false ou [] à absence certaine
- **Dépendance 6NLG :** Contrôler la résolution des groupes et serveurs AAA utilisés.

## 1.1.11 — Set 'aaa accounting system' (Automated)

**Champs IR :** `system.aaa.accounting_method_lists`

- **PASS proposé :** PASS si service=system, local_setting=configured, mode non none et méthode exploitable
- **FAIL (contraire) :** FAIL si listes system removed, none ou seulement références invalides
- **Absent complet :** FAIL si aucune liste accounting system en configuration complète
- **Partiel/indéterminé :** UNKNOWN: preuve insuffisante; ne pas assimiler null à false ou [] à absence certaine
- **Dépendance 6NLG :** Contrôler la résolution des groupes et serveurs AAA utilisés.

## Validation metadata

`PYTHONPATH=. python scripts/cis90_phase1_aaa_spec.py`

Cette commande contrôle la correspondance des 11 identifiants avec le catalogue officiel extrait et régénère les deux documents.
Elle ne lance ni moteur CIS ni audit sémantique.
