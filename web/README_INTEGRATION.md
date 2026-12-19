# NetAudit 6NLG — Cisco IOS 15 + Squid + NGINX

Application locale issue du site Flask fourni dans `NETAUDIT_SITE_EXISTANT.zip`. Le moteur Cisco et ses templates TTP originaux sont conservés. Le nouveau module `netaudit_proxy` raccorde la chaîne Proxy V3 → IR V5 → audit Final V3, dans un processus de calcul séparé. L'ancien sélecteur a été remplacé par un sélecteur unique à trois technologies. Les anciens modules, routes, scripts, lanceurs et sauvegardes du quatrième constructeur ne sont pas distribués. Les anciens projets sur le disque de l'utilisateur ne sont pas supprimés.

## Lancement (WSL Ubuntu, Python 3.10+)

Depuis le dossier extrait `6NLG_NETAUDIT_FINAL`, activer de préférence le venv Cisco existant (avec ses versions TTP/TTP-templates validées), puis :

```bash
python -m pip install -r requirements-web.txt
python -m unittest -v tests.test_integration_offline tests.test_web_integration
python launch_netaudit.py --port 5050
```

Ouvrir http://127.0.0.1:5050/ . Arrêter l'ancien serveur avant, ou utiliser un autre port (`--port 5051`). Les seules technologies acceptées au sélecteur sont Cisco IOS 15, Squid et NGINX. Les routes Cisco `/api/stage/<stage>`, `/api/fusion/<id>` et les cinq rapports historiques restent inchangées. L'application n'est pas conçue pour une exposition publique ni pour un service multi-utilisateur authentifié.

## Proxy — mode d'emploi

1. Choisir Squid ou NGINX dans le sélecteur commun et cliquer sur Changer de technologie.
2. Importer un fichier `.conf`, `.cfg`, `.txt`, ou un ZIP contenant la configuration principale et ses includes texte (taille compressée ≤ 1 Mio, taille décompressée ≤ 2 Mio, 64 fichiers maximum). Le fichier principal est automatiquement identifié s'il existe un seul `squid.conf` ou `nginx.conf`, sinon indiquer son chemin relatif. Tous les includes doivent être dans le répertoire du fichier principal ou ses sous-répertoires. Ne pas joindre de clés privées, de certificats ou de fichiers d'identifiants. Les includes non fournis restent indéterminés ; aucune récupération sur le réseau ni lecture arbitraire de la machine.
3. Déclarer la portée partielle ou complète. Une déclaration complète ne constitue pas une preuve de complétude.
4. Choisir le profil réel (par défaut, pas d'hypothèses propres au corpus synthétique) ou le profil laboratoire. Le profil laboratoire reprend les hypothèses des benchmarks validés, notamment Squid 5.9. La politique de seuils fournie reste une politique de laboratoire à faire approuver pour la production.
5. Cliquer sur Lancer les trois phases. Une seule exécution produit le parsing, l'IR et l'audit. Les onglets affichent directives, fichiers inclus, diagnostics, groupes, verdicts, preuves et vérifications restantes. Les exports JSON, HTML et PDF proviennent du même résultat. Le ZIP final rassemble ces résultats. Le PDF est un résumé ; les JSON/HTML contiennent les détails. Cisco conserve ses rapports HTML existants, imprimables en PDF depuis le navigateur.

## Tests de démonstration

Les dix archives dans `exemples_proxy/` reprennent les configurations du benchmark complexe. Sélectionner le constructeur adéquat, `complète` et `Simulation laboratoire`. Les oracles historiques restent dans `proxy_engine/benchmark_complex_10/manifest.json`. Les dix imports par le mécanisme hors HTTP ont réussi : 365 directives préservées, 330 verdicts, 53/53 assertions ciblées, zéro UNKNOWN (profil laboratoire). La campagne complète du moteur embarqué donne 256/256 assertions. Ces tests sont des validations ciblées, pas une preuve de précision universelle.

Le test `tests.test_web_integration` vérifie les trois pages, l'audit Cisco, les dix imports Proxy via HTTP, les exports, la protection CSRF et la séparation des sessions. **Dans l'environnement de préparation, Flask et TTP étaient absents : les quatre groupes de tests HTTP ont été ignorés.** Ils doivent être exécutés dans le venv WSL avant la démonstration. Les versions des templates TTP installés doivent rester identiques aux snapshots fournis, comme dans le site d'origine. Les sept groupes hors serveur ont réussi. Voir `validation_integration/`.

Pour relancer les 256 assertions historiques, indépendamment du serveur :

```bash
cd proxy_engine
python 6NLG_PROXY_AUDIT_FINAL_V3.py --only-tests
cd ..
```

## Limites et sécurité

- Les moteurs sont préservés ; le worker adapte seulement l'import, la portée et la projection d'affichage. Le profil réel peut donner davantage d'UNKNOWN que le profil laboratoire.
- Aucun binaire Squid/NGINX, aucune directive de configuration, ni aucun scan réseau n'est lancé par le site. Les validations natives/dynamiques antérieures ne s'appliquent pas automatiquement aux nouveaux imports.
- NGINX : 40 recommandations CIS Proxy + 6 extensions ; 34 évaluateurs statiques et 12 manuels. Squid : 20 évaluateurs statiques selon le référentiel interne. Les verdicts ne constituent pas une certification CIS intégrale. Les preuves de déploiement manquantes ne sont pas inventées.
- Import texte traité dans un dossier temporaire privé puis supprimé ; résultat gardé en mémoire de façon bornée pendant 30 minutes, purgé à la prochaine requête de rapport/stockage ou au redémarrage. Pas d'envoi à un service externe. Le masquage des secrets connus n'est pas exhaustif ; ne pas importer des secrets. Les résultats et exports peuvent contenir des informations sensibles.
- Les limites de taille, d'extraction, de temps de calcul et de ressources réduisent les risques d'imports abusifs ; le worker n'est pas une sandbox de sécurité système. Usage local seulement. Pas d'authentification utilisateur ni de test de charge de production.
- Fusion complémentaire Cisco conservée. Pour Proxy, réimporter le ZIP complet si des includes manquent ; aucune fusion sémantique automatique de deux configurations Proxy distinctes n'a été implémentée.
