# CIS90 — Référentiel unifié des 87 règles automatisées

**Statut : formalisation documentaire à valider ; moteur CIS90 non implémenté.**

87 règles documentées ; 3 contrôles manuels explicitement exclus.

Le texte Audit du benchmark est conservé dans le JSON pour une revue ligne à ligne.

## 1.1.1 — Enable 'aaa new-model' (Automated)

**IR :** `system.aaa.enabled`

**Critère positif proposé :** PASS si enabled=true, dernière définition applicable aaa new-model

**Limite / dépendance :** 

**Contrôle contraire :** FAIL si enabled=false, notamment no aaa new-model

**Partial :** UNKNOWN: preuve insuffisante; ne pas assimiler null à false ou [] à absence certaine

## 1.1.2 — Enable 'aaa authentication login' (Automated)

**IR :** `system.aaa.enabled`, `system.aaa.authentication_method_lists`

**Critère positif proposé :** PASS si au moins une liste service=login, local_setting=configured et méthodes non vides est présente avec AAA actif

**Limite / dépendance :** Si method=group avec référence nommée: vérifier groupe AAA et serveurs déclarés; protocole group radius/tacacs distinct d'un nom.

**Contrôle contraire :** FAIL si toutes les listes login sont removed, vides ou AAA désactivé

**Partial :** UNKNOWN: preuve insuffisante; ne pas assimiler null à false ou [] à absence certaine

## 1.1.3 — Enable 'aaa authentication enable default' (Automated)

**IR :** `system.aaa.enabled`, `system.aaa.authentication_method_lists`

**Critère positif proposé :** PASS si service=enable et name=default, local_setting=configured, méthodes non vides, AAA actif

**Limite / dépendance :** Vérifier séparément tout groupe AAA référencé; ne pas confondre authentication enable avec authentication login.

**Contrôle contraire :** FAIL si enable default supprimé, sans méthodes utilisables, ou AAA désactivé

**Partial :** UNKNOWN: preuve insuffisante; ne pas assimiler null à false ou [] à absence certaine

## 1.1.4 — Set 'login authentication for 'line con 0' (Automated)

**IR :** `system.management.lines`, `system.aaa.authentication_method_lists`

**Critère positif proposé :** PASS si chaque ligne console applicable comporte authentication.method=aaa et référence une liste login configurée (ou default implicite prouvé)

**Limite / dépendance :** Résoudre method_list dans les listes service=login; résolution absente du helper VTY existant pour console.

**Contrôle contraire :** FAIL si console présente avec méthode locale/line_password, liste absente ou supprimée

**Partial :** UNKNOWN: preuve insuffisante; ne pas assimiler null à false ou [] à absence certaine

## 1.1.5 — Set 'login authentication for 'line tty' (Automated)

**IR :** `system.management.lines`, `system.aaa.authentication_method_lists`

**Critère positif proposé :** PASS si chaque ligne TTY applicable utilise une liste login AAA configurée

**Limite / dépendance :** Résoudre les listes login pour chaque TTY; ne pas utiliser effective_vty pour TTY.

**Contrôle contraire :** FAIL si TTY applicable utilise une autre méthode ou une référence login non déclarée

**Partial :** UNKNOWN: preuve insuffisante; ne pas assimiler null à false ou [] à absence certaine

## 1.1.6 — Set 'login authentication for 'line vty' (Automated)

**IR :** `system.management.lines`, `system.aaa.authentication_method_lists`

**Critère positif proposé :** PASS si toutes les VTY effectives couvertes ont authentication.method=aaa avec liste login résolue

**Limite / dépendance :** Utiliser dependencies.management.effective_vty; gérer plages VTY superposées, la dernière redéfinition et statut RESOLVED/MISSING/UNKNOWN.

**Contrôle contraire :** FAIL si une VTY effective omet la sélection AAA, référence une liste supprimée/manquante ou utilise une autre méthode

**Partial :** UNKNOWN: preuve insuffisante; ne pas assimiler null à false ou [] à absence certaine

## 1.1.7 — Set 'aaa accounting' to log all privileged use commands using 'commands 15' (Automated)

**IR :** `system.aaa.accounting_method_lists`

**Critère positif proposé :** PASS si existe service=commands, privilege_level=15, local_setting=configured, accounting_mode=start-stop|stop-only|wait-start et méthodes valides

**Limite / dépendance :** Pour method=group, résoudre le nom du groupe AAA et ses serveurs; distinguer sélecteur radius/tacacs.

**Contrôle contraire :** FAIL si seulement niveau différent de 15, mode none, liste removed ou groupe manifestement manquant

**Partial :** UNKNOWN: preuve insuffisante; ne pas assimiler null à false ou [] à absence certaine

## 1.1.8 — Set 'aaa accounting connection' (Automated)

**IR :** `system.aaa.accounting_method_lists`

**Critère positif proposé :** PASS si service=connection, local_setting=configured, accounting_mode approprié et destination d'accounting définie

**Limite / dépendance :** Contrôler les références de groupes et de serveurs AAA pour la méthode utilisée.

**Contrôle contraire :** FAIL si service=connection supprimé, mode none ou destination explicitement invalide

**Partial :** UNKNOWN: preuve insuffisante; ne pas assimiler null à false ou [] à absence certaine

## 1.1.9 — Set 'aaa accounting exec' (Automated)

**IR :** `system.aaa.accounting_method_lists`

**Critère positif proposé :** PASS si service=exec, local_setting=configured, mode non none et méthode exploitable

**Limite / dépendance :** Contrôler la résolution des groupes et serveurs AAA utilisés.

**Contrôle contraire :** FAIL si toutes les listes exec sont removed, none ou ont des références invalides

**Partial :** UNKNOWN: preuve insuffisante; ne pas assimiler null à false ou [] à absence certaine

## 1.1.10 — Set 'aaa accounting network' (Automated)

**IR :** `system.aaa.accounting_method_lists`

**Critère positif proposé :** PASS si service=network, local_setting=configured, mode non none et méthode exploitable

**Limite / dépendance :** Contrôler la résolution des groupes et serveurs AAA utilisés.

**Contrôle contraire :** FAIL si listes network removed, none ou seulement références invalides

**Partial :** UNKNOWN: preuve insuffisante; ne pas assimiler null à false ou [] à absence certaine

## 1.1.11 — Set 'aaa accounting system' (Automated)

**IR :** `system.aaa.accounting_method_lists`

**Critère positif proposé :** PASS si service=system, local_setting=configured, mode non none et méthode exploitable

**Limite / dépendance :** Contrôler la résolution des groupes et serveurs AAA utilisés.

**Contrôle contraire :** FAIL si listes system removed, none ou seulement références invalides

**Partial :** UNKNOWN: preuve insuffisante; ne pas assimiler null à false ou [] à absence certaine

## 1.2.1 — Set 'privilege 1' for local users (Automated)

**IR :** `system.aaa.local_users`

**Critère positif proposé :** Tous les utilisateurs locaux concernés ont privilege_level=1 explicite

**Limite / dépendance :** Ne pas confondre privilege_level absent avec niveau 1 implicite

**Contrôle contraire :** FAIL si la configuration complète prouve la contradiction du critère positif

**Partial :** UNKNOWN si source partielle, champ None, référence inconnue ou dépendance non prouvée

## 1.2.2 — Set 'transport input ssh' for 'line vty' connections (Automated)

**IR :** `system.management.lines`

**Critère positif proposé :** Chaque VTY effective accepte uniquement transport input ssh

**Limite / dépendance :** Résoudre recouvrements de plages VTY et négations

**Contrôle contraire :** FAIL si la configuration complète prouve la contradiction du critère positif

**Partial :** UNKNOWN si source partielle, champ None, référence inconnue ou dépendance non prouvée

## 1.2.3 — Set 'no exec' for 'line aux 0' (Automated)

**IR :** `system.management.lines`

**Critère positif proposé :** La ligne aux 0 effective a exec_enabled=false

**Limite / dépendance :** Si AUX non observé, déterminer applicabilité avant N/A

**Contrôle contraire :** FAIL si la configuration complète prouve la contradiction du critère positif

**Partial :** UNKNOWN si source partielle, champ None, référence inconnue ou dépendance non prouvée

## 1.2.4 — Create 'access-list' for use with 'line vty' (Automated)

**IR :** `security.acls`

**Critère positif proposé :** Une ACL d'administration destinée aux VTY existe et possède des entrées

**Limite / dépendance :** La seule existence ne prouve pas l'attachement aux VTY

**Contrôle contraire :** FAIL si la configuration complète prouve la contradiction du critère positif

**Partial :** UNKNOWN si source partielle, champ None, référence inconnue ou dépendance non prouvée

## 1.2.5 — Set 'access-class' for 'line vty' (Automated)

**IR :** `system.management.lines`

**Critère positif proposé :** Toutes les VTY effectives ont un access_list défini

**Limite / dépendance :** Résoudre chaque référence ACL via dependencies.management

**Contrôle contraire :** FAIL si la configuration complète prouve la contradiction du critère positif

**Partial :** UNKNOWN si source partielle, champ None, référence inconnue ou dépendance non prouvée

## 1.2.6 — Set 'exec-timeout' to less than or equal to 10 minutes for 'line aux 0' (Automated)

**IR :** `system.management.lines`

**Critère positif proposé :** Chaque AUX effective a idle_timeout_seconds entre 1 et 600

**Limite / dépendance :** Une valeur zéro désactive le timeout; traiter la ligne absente explicitement

**Contrôle contraire :** FAIL si la configuration complète prouve la contradiction du critère positif

**Partial :** UNKNOWN si source partielle, champ None, référence inconnue ou dépendance non prouvée

## 1.2.7 — Set 'exec-timeout' to less than or equal to 10 minutes 'line console 0' (Automated)

**IR :** `system.management.lines`

**Critère positif proposé :** Chaque console effective a idle_timeout_seconds entre 1 et 600

**Limite / dépendance :** Vérifier les valeurs par défaut IOS et source complète

**Contrôle contraire :** FAIL si la configuration complète prouve la contradiction du critère positif

**Partial :** UNKNOWN si source partielle, champ None, référence inconnue ou dépendance non prouvée

## 1.2.8 — Set 'exec-timeout' less than or equal to 10 minutes 'line tty' (Automated)

**IR :** `system.management.lines`

**Critère positif proposé :** Chaque TTY effective a idle_timeout_seconds entre 1 et 600

**Limite / dépendance :** Déterminer le périmètre des TTY réelles

**Contrôle contraire :** FAIL si la configuration complète prouve la contradiction du critère positif

**Partial :** UNKNOWN si source partielle, champ None, référence inconnue ou dépendance non prouvée

## 1.2.9 — Set 'exec-timeout' to less than or equal to 10 minutes 'line vty' (Automated) 

**IR :** `system.management.lines`

**Critère positif proposé :** Chaque VTY effective a idle_timeout_seconds entre 1 et 600

**Limite / dépendance :** Respecter la dernière redéfinition des plages

**Contrôle contraire :** FAIL si la configuration complète prouve la contradiction du critère positif

**Partial :** UNKNOWN si source partielle, champ None, référence inconnue ou dépendance non prouvée

## 1.2.10 — Set 'exec-timeout' to less than or equal to 10 minutes 'line vty' (Automated) 

**IR :** `system.management.lines`

**Critère positif proposé :** La sortie opérationnelle show line vty prouve un timeout conforme

**Limite / dépendance :** IR de configuration seul insuffisant lorsque la valeur par défaut ne figure pas dans running-config

**Contrôle contraire :** FAIL si la configuration complète prouve la contradiction du critère positif

**Partial :** UNKNOWN si source partielle, champ None, référence inconnue ou dépendance non prouvée

## 1.2.11 — Set 'transport input none' for 'line aux 0' (Automated)

**IR :** `system.management.lines`

**Critère positif proposé :** AUX effective a allowed_transports=[none]

**Limite / dépendance :** Conserver la différence entre [] inconnu et none explicite

**Contrôle contraire :** FAIL si la configuration complète prouve la contradiction du critère positif

**Partial :** UNKNOWN si source partielle, champ None, référence inconnue ou dépendance non prouvée

## 1.3.1 — Set the 'banner-text' for 'banner exec' (Automated)

**IR :** `system.identity.banners`

**Critère positif proposé :** banner exec présent avec text_present=true

**Limite / dépendance :** Texte occulté; distinguer type exec et contenu absent

**Contrôle contraire :** FAIL si la configuration complète prouve la contradiction du critère positif

**Partial :** UNKNOWN si source partielle, champ None, référence inconnue ou dépendance non prouvée

## 1.3.2 — Set the 'banner-text' for 'banner login' (Automated)

**IR :** `system.identity.banners`

**Critère positif proposé :** banner login présent avec text_present=true

**Limite / dépendance :** Texte occulté; distinguer type login et contenu absent

**Contrôle contraire :** FAIL si la configuration complète prouve la contradiction du critère positif

**Partial :** UNKNOWN si source partielle, champ None, référence inconnue ou dépendance non prouvée

## 1.3.3 — Set the 'banner-text' for 'banner motd' (Automated)

**IR :** `system.identity.banners`

**Critère positif proposé :** banner motd présent avec text_present=true

**Limite / dépendance :** Texte occulté; distinguer type motd et contenu absent

**Contrôle contraire :** FAIL si la configuration complète prouve la contradiction du critère positif

**Partial :** UNKNOWN si source partielle, champ None, référence inconnue ou dépendance non prouvée

## 1.4.1 — Set 'password' for 'enable secret' (Automated)

**IR :** `system.aaa.enable_secret_configured`

**Critère positif proposé :** Secret enable explicitement configuré

**Limite / dépendance :** Aucun secret en clair dans IR; ne pas accepter enable password seul

**Contrôle contraire :** FAIL si la configuration complète prouve la contradiction du critère positif

**Partial :** UNKNOWN si source partielle, champ None, référence inconnue ou dépendance non prouvée

## 1.4.2 — Enable 'service password-encryption' (Automated)

**IR :** `system.ip_services.password_encryption_service`

**Critère positif proposé :** service password-encryption effectif à true

**Limite / dépendance :** no service password-encryption doit annuler le paramètre

**Contrôle contraire :** FAIL si la configuration complète prouve la contradiction du critère positif

**Partial :** UNKNOWN si source partielle, champ None, référence inconnue ou dépendance non prouvée

## 1.4.3 — Set 'username secret' for all local users (Automated)

**IR :** `system.aaa.local_users`

**Critère positif proposé :** Chaque compte local concerné utilise username secret et non password

**Limite / dépendance :** Distinguer credential_type de credential_configured sans exposer le secret

**Contrôle contraire :** FAIL si la configuration complète prouve la contradiction du critère positif

**Partial :** UNKNOWN si source partielle, champ None, référence inconnue ou dépendance non prouvée

## 1.5.1 — Set 'no snmp-server' to disable SNMP when unused (Automated)

**IR :** `system.snmp.enabled`

**Critère positif proposé :** Si SNMP inutilisé, no snmp-server explicite et enabled=false

**Limite / dépendance :** L'état métier SNMP inutilisé exige une preuve externe

**Contrôle contraire :** FAIL si la configuration complète prouve la contradiction du critère positif

**Partial :** UNKNOWN si source partielle, champ None, référence inconnue ou dépendance non prouvée

## 1.5.2 — Unset 'private' for 'snmp-server community' (Automated)

**IR :** `system.snmp.communities`

**Critère positif proposé :** Aucune communauté ne porte le nom par défaut private

**Limite / dépendance :** Nom secret masqué; utiliser indicateur weak_default_name/provenance sans exposer

**Contrôle contraire :** FAIL si la configuration complète prouve la contradiction du critère positif

**Partial :** UNKNOWN si source partielle, champ None, référence inconnue ou dépendance non prouvée

## 1.5.3 — Unset 'public' for 'snmp-server community' (Automated)

**IR :** `system.snmp.communities`

**Critère positif proposé :** Aucune communauté ne porte le nom par défaut public

**Limite / dépendance :** Nom secret masqué; indicateur weak_default_name ne distingue pas public/private

**Contrôle contraire :** FAIL si la configuration complète prouve la contradiction du critère positif

**Partial :** UNKNOWN si source partielle, champ None, référence inconnue ou dépendance non prouvée

## 1.5.4 — Do not set 'RW' for any 'snmp-server community' (Automated)

**IR :** `system.snmp.communities`

**Critère positif proposé :** Toutes les communautés ont access=ro; aucune rw

**Limite / dépendance :** Appliquer à toutes les communautés effectives

**Contrôle contraire :** FAIL si la configuration complète prouve la contradiction du critère positif

**Partial :** UNKNOWN si source partielle, champ None, référence inconnue ou dépendance non prouvée

## 1.5.5 — Set the ACL for each 'snmp-server community' (Automated)

**IR :** `system.snmp.communities`

**Critère positif proposé :** Chaque communauté possède une référence access_list valide

**Limite / dépendance :** Résoudre ACL et vérifier existence de règles effectives

**Contrôle contraire :** FAIL si la configuration complète prouve la contradiction du critère positif

**Partial :** UNKNOWN si source partielle, champ None, référence inconnue ou dépendance non prouvée

## 1.5.6 — Create an 'access-list' for use with SNMP (Automated)

**IR :** `security.acls`

**Critère positif proposé :** ACL utilisée par SNMP déclarée avec règles adaptées

**Limite / dépendance :** L'existence seule ne prouve pas l'usage: croiser SNMP communities

**Contrôle contraire :** FAIL si la configuration complète prouve la contradiction du critère positif

**Partial :** UNKNOWN si source partielle, champ None, référence inconnue ou dépendance non prouvée

## 1.5.7 — Set 'snmp-server host' when using SNMP (Automated)

**IR :** `system.snmp.hosts`

**Critère positif proposé :** Si SNMP utilisé, au moins un hôte de notification est configuré

**Limite / dépendance :** Mode inutilisé/incomplet nécessite qualification

**Contrôle contraire :** FAIL si la configuration complète prouve la contradiction du critère positif

**Partial :** UNKNOWN si source partielle, champ None, référence inconnue ou dépendance non prouvée

## 1.5.8 — Set 'snmp-server enable traps snmp' (Automated)

**IR :** `system.snmp.snmp_traps_enabled`

**Critère positif proposé :** SNMP traps snmp activé explicitement

**Limite / dépendance :** Vérifier l'effet des commandes no

**Contrôle contraire :** FAIL si la configuration complète prouve la contradiction du critère positif

**Partial :** UNKNOWN si source partielle, champ None, référence inconnue ou dépendance non prouvée

## 1.5.9 — Set 'priv' for each 'snmp-server group' using SNMPv3 (Automated)

**IR :** `system.snmp.groups`

**Critère positif proposé :** Chaque groupe SNMPv3 a security_level=priv

**Limite / dépendance :** Groupe référencé par utilisateurs doit exister

**Contrôle contraire :** FAIL si la configuration complète prouve la contradiction du critère positif

**Partial :** UNKNOWN si source partielle, champ None, référence inconnue ou dépendance non prouvée

## 1.5.10 — Require 'aes 128' as minimum for 'snmp-server user' when using SNMPv3 (Automated)

**IR :** `system.snmp.users`

**Critère positif proposé :** Chaque utilisateur SNMPv3 a privacy_algorithm AES >=128

**Limite / dépendance :** Résoudre group_reference; aucun secret brut dans IR

**Contrôle contraire :** FAIL si la configuration complète prouve la contradiction du critère positif

**Partial :** UNKNOWN si source partielle, champ None, référence inconnue ou dépendance non prouvée

## 2.1.1.1.1 — Set the 'hostname' (Automated)

**IR :** `system.identity.hostname`

**Critère positif proposé :** hostname non vide et non par défaut

**Limite / dépendance :** Un nom présent ne suffit pas toujours à prouver la politique locale

**Contrôle contraire :** FAIL si la configuration complète prouve la contradiction du critère positif

**Partial :** UNKNOWN si source partielle, champ None, référence inconnue ou dépendance non prouvée

## 2.1.1.1.2 — Set the 'ip domain-name' (Automated)

**IR :** `system.identity.domain_name`

**Critère positif proposé :** ip domain-name configuré non vide

**Limite / dépendance :** Vérifier no ip domain-name

**Contrôle contraire :** FAIL si la configuration complète prouve la contradiction du critère positif

**Partial :** UNKNOWN si source partielle, champ None, référence inconnue ou dépendance non prouvée

## 2.1.1.1.3 — Set 'modulus' to greater than or equal to 2048 for 'crypto key generate rsa' (Automated)

**IR :** `system.management.ssh.rsa_modulus_bits`

**Critère positif proposé :** Taille RSA connue et >=2048 bits

**Limite / dépendance :** Ne jamais inventer 2048 si taille inconnue

**Contrôle contraire :** FAIL si la configuration complète prouve la contradiction du critère positif

**Partial :** UNKNOWN si source partielle, champ None, référence inconnue ou dépendance non prouvée

## 2.1.1.1.4 — Set 'seconds' for 'ip ssh timeout' (Automated)

**IR :** `system.management.ssh.timeout_seconds`

**Critère positif proposé :** Timeout SSH configuré et conforme au seuil CIS détaillé

**Limite / dépendance :** show ip ssh peut être indispensable; seuil à confirmer par politique source

**Contrôle contraire :** FAIL si la configuration complète prouve la contradiction du critère positif

**Partial :** UNKNOWN si source partielle, champ None, référence inconnue ou dépendance non prouvée

## 2.1.1.1.5 — Set maximimum value for 'ip ssh authentication-retries' (Automated) . 98

**IR :** `system.management.ssh.authentication_retries`

**Critère positif proposé :** Retries SSH connus et <= maximum CIS détaillé

**Limite / dépendance :** show ip ssh peut être nécessaire; ne pas inventer la valeur par défaut

**Contrôle contraire :** FAIL si la configuration complète prouve la contradiction du critère positif

**Partial :** UNKNOWN si source partielle, champ None, référence inconnue ou dépendance non prouvée

## 2.1.1.2 — Set version 2 for 'ip ssh version' (Automated)

**IR :** `system.management.ssh.version`

**Critère positif proposé :** version=2 avec version_setting=configured ou preuve IOS équivalente

**Limite / dépendance :** version_setting=removed ne prouve pas SSHv2

**Contrôle contraire :** FAIL si la configuration complète prouve la contradiction du critère positif

**Partial :** UNKNOWN si source partielle, champ None, référence inconnue ou dépendance non prouvée

## 2.1.2 — Set 'no cdp run' (Automated)

**IR :** `system.ip_services.cdp_global_enabled`

**Critère positif proposé :** CDP global explicitement désactivé

**Limite / dépendance :** Ne pas confondre CDP interface et CDP global

**Contrôle contraire :** FAIL si la configuration complète prouve la contradiction du critère positif

**Partial :** UNKNOWN si source partielle, champ None, référence inconnue ou dépendance non prouvée

## 2.1.3 — Set 'no ip bootp server' (Automated)

**IR :** `system.ip_services.bootp_server_enabled`

**Critère positif proposé :** BOOTP serveur explicitement désactivé

**Limite / dépendance :** Distinguer absent dans fichier partiel et négation

**Contrôle contraire :** FAIL si la configuration complète prouve la contradiction du critère positif

**Partial :** UNKNOWN si source partielle, champ None, référence inconnue ou dépendance non prouvée

## 2.1.4 — Set 'no service dhcp' (Automated)

**IR :** `system.ip_services.dhcp_service_enabled`

**Critère positif proposé :** service dhcp explicitement désactivé

**Limite / dépendance :** Ne pas déduire de l'absence d'un pool DHCP

**Contrôle contraire :** FAIL si la configuration complète prouve la contradiction du critère positif

**Partial :** UNKNOWN si source partielle, champ None, référence inconnue ou dépendance non prouvée

## 2.1.5 — Set 'no ip identd' (Automated)

**IR :** `system.ip_services.identd_enabled`

**Critère positif proposé :** identd explicitement désactivé

**Limite / dépendance :** Ne pas assimiler None à false

**Contrôle contraire :** FAIL si la configuration complète prouve la contradiction du critère positif

**Partial :** UNKNOWN si source partielle, champ None, référence inconnue ou dépendance non prouvée

## 2.1.6 — Set 'service tcp-keepalives-in' (Automated)

**IR :** `system.ip_services.tcp_keepalives_in_enabled`

**Critère positif proposé :** TCP keepalives entrants activés

**Limite / dépendance :** La négation doit prévaloir si effective

**Contrôle contraire :** FAIL si la configuration complète prouve la contradiction du critère positif

**Partial :** UNKNOWN si source partielle, champ None, référence inconnue ou dépendance non prouvée

## 2.1.7 — Set 'service tcp-keepalives-out' (Automated)

**IR :** `system.ip_services.tcp_keepalives_out_enabled`

**Critère positif proposé :** TCP keepalives sortants activés

**Limite / dépendance :** La négation doit prévaloir si effective

**Contrôle contraire :** FAIL si la configuration complète prouve la contradiction du critère positif

**Partial :** UNKNOWN si source partielle, champ None, référence inconnue ou dépendance non prouvée

## 2.1.8 — Set 'no service pad' (Automated)

**IR :** `system.ip_services.pad_service_enabled`

**Critère positif proposé :** service pad explicitement désactivé

**Limite / dépendance :** Ne pas assimiler None à false

**Contrôle contraire :** FAIL si la configuration complète prouve la contradiction du critère positif

**Partial :** UNKNOWN si source partielle, champ None, référence inconnue ou dépendance non prouvée

## 2.2.1 — Set 'logging on' (Automated)

**IR :** `system.logging.enabled`

**Critère positif proposé :** logging on effectif à true

**Limite / dépendance :** Conserver négation logging on

**Contrôle contraire :** FAIL si la configuration complète prouve la contradiction du critère positif

**Partial :** UNKNOWN si source partielle, champ None, référence inconnue ou dépendance non prouvée

## 2.2.2 — Set 'buffer size' for 'logging buffered' (Automated)

**IR :** `system.logging.buffered_enabled`

**Critère positif proposé :** Logging buffered activé avec buffer_size_bytes renseigné

**Limite / dépendance :** Ne pas inventer taille par défaut absente du running-config

**Contrôle contraire :** FAIL si la configuration complète prouve la contradiction du critère positif

**Partial :** UNKNOWN si source partielle, champ None, référence inconnue ou dépendance non prouvée

## 2.2.3 — Set 'logging console critical' (Automated)

**IR :** `system.logging.console_severity`

**Critère positif proposé :** Console logging défini au niveau critical ou plus sévère

**Limite / dépendance :** Normaliser ordre des niveaux severity

**Contrôle contraire :** FAIL si la configuration complète prouve la contradiction du critère positif

**Partial :** UNKNOWN si source partielle, champ None, référence inconnue ou dépendance non prouvée

## 2.2.4 — Set IP address for 'logging host' (Automated)

**IR :** `system.logging.destinations`

**Critère positif proposé :** Au moins une adresse de destination syslog valide

**Limite / dépendance :** Valider type d'adresse et absence de doublons

**Contrôle contraire :** FAIL si la configuration complète prouve la contradiction du critère positif

**Partial :** UNKNOWN si source partielle, champ None, référence inconnue ou dépendance non prouvée

## 2.2.5 — Set 'logging trap informational' (Automated)

**IR :** `system.logging.trap_severity`

**Critère positif proposé :** Seuil de trap informational ou plus verbeux selon Audit CIS

**Limite / dépendance :** Vérifier l'ordre numérique des sévérités

**Contrôle contraire :** FAIL si la configuration complète prouve la contradiction du critère positif

**Partial :** UNKNOWN si source partielle, champ None, référence inconnue ou dépendance non prouvée

## 2.2.6 — Set 'service timestamps debug datetime' (Automated)

**IR :** `system.logging.timestamps`

**Critère positif proposé :** Timestamp debug datetime présent et actif

**Limite / dépendance :** Vérifier la catégorie debug et non log uniquement

**Contrôle contraire :** FAIL si la configuration complète prouve la contradiction du critère positif

**Partial :** UNKNOWN si source partielle, champ None, référence inconnue ou dépendance non prouvée

## 2.2.7 — Set 'logging source interface' (Automated)

**IR :** `system.logging.source_interface`

**Critère positif proposé :** Interface source logging déclarée et résolue

**Limite / dépendance :** Résoudre référence contre interfaces

**Contrôle contraire :** FAIL si la configuration complète prouve la contradiction du critère positif

**Partial :** UNKNOWN si source partielle, champ None, référence inconnue ou dépendance non prouvée

## 2.3.1.1 — Set 'ntp authenticate' (Automated)

**IR :** `system.ntp.authentication_enabled`

**Critère positif proposé :** NTP authenticate activé

**Limite / dépendance :** Les clés et trusted-key doivent être cohérentes

**Contrôle contraire :** FAIL si la configuration complète prouve la contradiction du critère positif

**Partial :** UNKNOWN si source partielle, champ None, référence inconnue ou dépendance non prouvée

## 2.3.1.2 — Set 'ntp authentication-key' (Automated)

**IR :** `system.ntp.authentication_keys`

**Critère positif proposé :** Au moins une clé NTP déclarée avec secret_configured=true

**Limite / dépendance :** Ne jamais sérialiser valeur de clé

**Contrôle contraire :** FAIL si la configuration complète prouve la contradiction du critère positif

**Partial :** UNKNOWN si source partielle, champ None, référence inconnue ou dépendance non prouvée

## 2.3.1.3 — Set the 'ntp trusted-key' (Automated)

**IR :** `system.ntp.trusted_key_ids`

**Critère positif proposé :** Au moins un trusted-key déclaré et correspondant à une clé existante

**Limite / dépendance :** Résoudre références key_id

**Contrôle contraire :** FAIL si la configuration complète prouve la contradiction du critère positif

**Partial :** UNKNOWN si source partielle, champ None, référence inconnue ou dépendance non prouvée

## 2.3.1.4 — Set 'key' for each 'ntp server' (Automated)

**IR :** `system.ntp.servers`

**Critère positif proposé :** Chaque serveur NTP concerné possède authentication_key_id résolu

**Limite / dépendance :** L'authentification NTP doit être activée

**Contrôle contraire :** FAIL si la configuration complète prouve la contradiction du critère positif

**Partial :** UNKNOWN si source partielle, champ None, référence inconnue ou dépendance non prouvée

## 2.3.2 — Set 'ip address' for 'ntp server' (Automated)

**IR :** `system.ntp.servers`

**Critère positif proposé :** Au moins un serveur NTP a une adresse IP utilisable

**Limite / dépendance :** Nom DNS exige DNS opérationnel ou preuve complémentaire

**Contrôle contraire :** FAIL si la configuration complète prouve la contradiction du critère positif

**Partial :** UNKNOWN si source partielle, champ None, référence inconnue ou dépendance non prouvée

## 2.4.1 — Create a single 'interface loopback' (Automated)

**IR :** `interfaces`

**Critère positif proposé :** Au moins une interface loopback définie et correctement identifiée

**Limite / dépendance :** Libellé CIS single loopback: vérifier si exactement une requise

**Contrôle contraire :** FAIL si la configuration complète prouve la contradiction du critère positif

**Partial :** UNKNOWN si source partielle, champ None, référence inconnue ou dépendance non prouvée

## 2.4.2 — Set AAA 'source-interface' (Automated)

**IR :** `system.aaa.radius_source_interface`

**Critère positif proposé :** Source-interface AAA configurée et référence une interface existante

**Limite / dépendance :** Vérifier aussi TACACS source-interface, selon contexte

**Contrôle contraire :** FAIL si la configuration complète prouve la contradiction du critère positif

**Partial :** UNKNOWN si source partielle, champ None, référence inconnue ou dépendance non prouvée

## 2.4.3 — Set 'ntp source' to Loopback Interface (Automated)

**IR :** `system.ntp.source_interface`

**Critère positif proposé :** NTP source_interface pointe vers interface kind=loopback

**Limite / dépendance :** Référence doit être résolue

**Contrôle contraire :** FAIL si la configuration complète prouve la contradiction du critère positif

**Partial :** UNKNOWN si source partielle, champ None, référence inconnue ou dépendance non prouvée

## 2.4.4 — Set 'ip tftp source-interface' to the Loopback Interface (Automated)

**IR :** `system.file_transfer`

**Critère positif proposé :** TFTP source-interface pointe vers loopback effective

**Limite / dépendance :** Vérifier champ précis dans FileTransfer

**Contrôle contraire :** FAIL si la configuration complète prouve la contradiction du critère positif

**Partial :** UNKNOWN si source partielle, champ None, référence inconnue ou dépendance non prouvée

## 3.1.1 — Set 'no ip source-route' (Automated)

**IR :** `system.ip_services.source_routing`

**Critère positif proposé :** ip source-route désactivé explicitement

**Limite / dépendance :** Distinguer no ip source-route et absence partielle

**Contrôle contraire :** FAIL si la configuration complète prouve la contradiction du critère positif

**Partial :** UNKNOWN si source partielle, champ None, référence inconnue ou dépendance non prouvée

## 3.1.3 — Set 'no interface tunnel' (Automated)

**IR :** `interfaces`

**Critère positif proposé :** Aucune interface kind=tunnel effective n'est définie

**Limite / dépendance :** Audit utilise show ip int brief: preuve opérationnelle peut être requise

**Contrôle contraire :** FAIL si la configuration complète prouve la contradiction du critère positif

**Partial :** UNKNOWN si source partielle, champ None, référence inconnue ou dépendance non prouvée

## 3.1.4 — Set 'ip verify unicast source reachable-via' (Automated)

**IR :** `interfaces`

**Critère positif proposé :** Chaque interface concernée active urpf_enabled=true avec mode conforme

**Limite / dépendance :** Déterminer interfaces externes et routes asymétriques

**Contrôle contraire :** FAIL si la configuration complète prouve la contradiction du critère positif

**Partial :** UNKNOWN si source partielle, champ None, référence inconnue ou dépendance non prouvée

## 3.3.1.1 — Set 'key chain' (Automated)

**IR :** `routing.key_chains`

**Critère positif proposé :** Une chaîne de clés EIGRP nécessaire est déclarée

**Limite / dépendance :** Résoudre son usage sur les interfaces EIGRP

**Contrôle contraire :** FAIL si la configuration complète prouve la contradiction du critère positif

**Partial :** UNKNOWN si source partielle, champ None, référence inconnue ou dépendance non prouvée

## 3.3.1.2 — Set 'key' (Automated)

**IR :** `routing.key_chains`

**Critère positif proposé :** Chaque chaîne EIGRP concernée contient au moins une entrée key

**Limite / dépendance :** Résoudre identité de chaîne

**Contrôle contraire :** FAIL si la configuration complète prouve la contradiction du critère positif

**Partial :** UNKNOWN si source partielle, champ None, référence inconnue ou dépendance non prouvée

## 3.3.1.3 — Set 'key-string' (Automated)

**IR :** `routing.key_chains`

**Critère positif proposé :** Chaque key EIGRP concernée a secret_configured=true

**Limite / dépendance :** Aucun secret brut; contrôler usage réel

**Contrôle contraire :** FAIL si la configuration complète prouve la contradiction du critère positif

**Partial :** UNKNOWN si source partielle, champ None, référence inconnue ou dépendance non prouvée

## 3.3.1.4 — Set 'address-family ipv4 autonomous-system' (Automated)

**IR :** `routing.eigrp`

**Critère positif proposé :** Une famille address-family ipv4 autonome est configurée pour EIGRP nommé

**Limite / dépendance :** Distinguer mode named/classic, AS et AF

**Contrôle contraire :** FAIL si la configuration complète prouve la contradiction du critère positif

**Partial :** UNKNOWN si source partielle, champ None, référence inconnue ou dépendance non prouvée

## 3.3.1.5 — Set 'af-interface default' (Automated)

**IR :** `routing.eigrp`

**Critère positif proposé :** Un bloc af-interface default applicable est présent

**Limite / dépendance :** Ne pas inventer une interface physique default

**Contrôle contraire :** FAIL si la configuration complète prouve la contradiction du critère positif

**Partial :** UNKNOWN si source partielle, champ None, référence inconnue ou dépendance non prouvée

## 3.3.1.6 — Set 'authentication key-chain' (Automated)

**IR :** `routing.eigrp`

**Critère positif proposé :** Chaque interface EIGRP nommée concernée a authentication.key_chain_reference résolue

**Limite / dépendance :** Résoudre clé via routing.key_chains

**Contrôle contraire :** FAIL si la configuration complète prouve la contradiction du critère positif

**Partial :** UNKNOWN si source partielle, champ None, référence inconnue ou dépendance non prouvée

## 3.3.1.7 — Set 'authentication mode md5' (Automated)

**IR :** `routing.eigrp`

**Critère positif proposé :** Chaque interface EIGRP nommée concernée a authentication.method=md5

**Limite / dépendance :** Évaluer named vs classic et override interface

**Contrôle contraire :** FAIL si la configuration complète prouve la contradiction du critère positif

**Partial :** UNKNOWN si source partielle, champ None, référence inconnue ou dépendance non prouvée

## 3.3.1.8 — Set 'ip authentication key-chain eigrp' (Automated)

**IR :** `routing.eigrp_interfaces`

**Critère positif proposé :** Chaque interface EIGRP classique concernée référence une key-chain valide

**Limite / dépendance :** Résoudre AS/AF et chaîne

**Contrôle contraire :** FAIL si la configuration complète prouve la contradiction du critère positif

**Partial :** UNKNOWN si source partielle, champ None, référence inconnue ou dépendance non prouvée

## 3.3.1.9 — Set 'ip authentication mode eigrp' (Automated)

**IR :** `routing.eigrp_interfaces`

**Critère positif proposé :** Chaque interface EIGRP classique concernée configure authentication.method=md5

**Limite / dépendance :** Vérifier AS et mode effective

**Contrôle contraire :** FAIL si la configuration complète prouve la contradiction du critère positif

**Partial :** UNKNOWN si source partielle, champ None, référence inconnue ou dépendance non prouvée

## 3.3.2.1 — Set 'authentication message-digest' for OSPF area (Automated)

**IR :** `routing.ospf`

**Critère positif proposé :** Les zones OSPF applicables ont authentication.method=message_digest

**Limite / dépendance :** Résoudre zone, interface et négations

**Contrôle contraire :** FAIL si la configuration complète prouve la contradiction du critère positif

**Partial :** UNKNOWN si source partielle, champ None, référence inconnue ou dépendance non prouvée

## 3.3.2.2 — Set 'ip ospf message-digest-key md5' (Automated)

**IR :** `routing.interface_authentication`

**Critère positif proposé :** Chaque interface OSPF concernée configure une clé MD5 message-digest

**Limite / dépendance :** Résoudre référence au processus OSPF et key-id

**Contrôle contraire :** FAIL si la configuration complète prouve la contradiction du critère positif

**Partial :** UNKNOWN si source partielle, champ None, référence inconnue ou dépendance non prouvée

## 3.3.3.1 — Set 'key chain' (Automated)

**IR :** `routing.key_chains`

**Critère positif proposé :** Chaîne de clés RIP requise déclarée

**Limite / dépendance :** Vérifier liaison aux interfaces RIP

**Contrôle contraire :** FAIL si la configuration complète prouve la contradiction du critère positif

**Partial :** UNKNOWN si source partielle, champ None, référence inconnue ou dépendance non prouvée

## 3.3.3.2 — Set 'key' (Automated)

**IR :** `routing.key_chains`

**Critère positif proposé :** Chaîne RIP concernée contient au moins une entrée key

**Limite / dépendance :** Résoudre chaîne utilisée

**Contrôle contraire :** FAIL si la configuration complète prouve la contradiction du critère positif

**Partial :** UNKNOWN si source partielle, champ None, référence inconnue ou dépendance non prouvée

## 3.3.3.3 — Set 'key-string' (Automated)

**IR :** `routing.key_chains`

**Critère positif proposé :** Clés RIP concernées ont secret_configured=true

**Limite / dépendance :** Ne pas exposer mot de passe

**Contrôle contraire :** FAIL si la configuration complète prouve la contradiction du critère positif

**Partial :** UNKNOWN si source partielle, champ None, référence inconnue ou dépendance non prouvée

## 3.3.3.4 — Set 'ip rip authentication key-chain' (Automated)

**IR :** `routing.interface_authentication`

**Critère positif proposé :** Chaque interface RIP concernée référence une key-chain définie

**Limite / dépendance :** Résoudre chaîne et interface

**Contrôle contraire :** FAIL si la configuration complète prouve la contradiction du critère positif

**Partial :** UNKNOWN si source partielle, champ None, référence inconnue ou dépendance non prouvée

## 3.3.3.5 — Set 'ip rip authentication mode' to 'md5' (Automated)

**IR :** `routing.interface_authentication`

**Critère positif proposé :** Chaque interface RIP concernée a authentication mode MD5

**Limite / dépendance :** Vérifier méthode effective et négation

**Contrôle contraire :** FAIL si la configuration complète prouve la contradiction du critère positif

**Partial :** UNKNOWN si source partielle, champ None, référence inconnue ou dépendance non prouvée

## 3.3.4.1 — Set 'neighbor password' (Automated)

**IR :** `routing.bgp`

**Critère positif proposé :** Chaque voisin BGP concerné possède une authentification par mot de passe configurée

**Limite / dépendance :** Résoudre voisins/groupes de pairs et héritage; aucun secret brut

**Contrôle contraire :** FAIL si la configuration complète prouve la contradiction du critère positif

**Partial :** UNKNOWN si source partielle, champ None, référence inconnue ou dépendance non prouvée

## Contrôles manuels (hors automatisation)

- 3.1.2 — Set 'no ip proxy-arp' (Manual)
- 3.2.1 — Set 'ip access-list extended' to Forbid Private Source Addresses from External Networks (Manual)
- 3.2.2 — Set inbound 'ip access-group' on the External Interface (Manual)

## Suite

Revue CIS des seuils et cas par défaut → formalisation prédicats exécutables → tests goldens → moteur.
