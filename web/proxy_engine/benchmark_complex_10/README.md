# 6NLG — Benchmark complexe 10 (hors corpus historique)

5 configurations Squid et 5 NGINX, avec 6 includes résolus. Exécuter depuis la racine 6NLG_PROXY après extraction du ZIP :

    python3 benchmark_complex_10/run.py

Le script utilise les modules V3, V4/V5, proxy_audit_validation, proxy_crypto_patch et 6NLG_PROXY_AUDIT_FINAL_V2.py déjà installés. Il ne modifie ni le corpus ni le moteur. Sortie : output/benchmark_complex_10. Le code de retour 1 signale un écart aux oracles ou une chaîne incomplète ; les rapports sont tout de même écrits.

Chaque cas contient le fichier principal et ses éventuels includes. Les chemins de certificats, CA, logs, helper d'authentification et fichier d'utilisateurs sont des références de laboratoire : aucun secret réel fourni. Les domaines .example et réseaux de documentation sont intentionnels. Les configs vulnérables sont réservées à l'analyse hors ligne. Ne pas démarrer les services avec ces fichiers.

Le runner exécute process() du parser V3 (résolution include), enrich() de V5 et audit() du moteur Final V2. Pour chaque cas : AST, IR brut, IR V5, résultats audit et validation. La conservation compare toutes les directives avec arguments, contexte, ligne et source. Ce test ne prouve pas la correction sémantique universelle du parser.

Les oracles manifest.json sont des assertions ciblées écrites avant exécution du moteur. Ils ne couvrent pas tous les 330 verdicts. La politique utilisée est la politique laboratoire Final V2 par défaut. Les résultats de référence ne sont pas une certification CIS, et aucun test natif n'a été exécuté. Pour un test natif, préparer dans un environnement isolé les certificats, la CA, les fichiers de logs et d'authentification et la résolution des backends.

Résultats de référence : 10/10 chaînes complètes, 365 directives conservées, 6 includes, 330 évaluations, 48/53 assertions. Les cinq écarts sont volontairement conservés : SQ-C03 SQ-04/SQ-05 (ACL manager non prise en charge par ces évaluateurs), NG-C01/NG-C02 5.1.1 (CONDITIONAL_OVERRIDE), NG-C01 EXT-04 (redirection HTTP considérée comme absence de protection). Les deux premiers sont des indéterminations sur un cas de masquage/conflit attendu, les deux suivants nécessitent une analyse conditionnelle, le dernier est un écart à la politique de test qui considère la redirection fixe vers un vhost protégé comme acceptable. Ne pas modifier les oracles pour masquer ces écarts.
