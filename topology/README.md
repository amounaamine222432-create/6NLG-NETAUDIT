# NetAudit : qualification topologique finale — Cisco uniquement
Rejoue le scénario triangle et la passerelle TTP->NDTS validée WSL, puis ajoute une couche LAB conditionnelle séparée. Le code et les fichiers MV08 V2-D restent inchangés. Ne jamais utiliser les verdicts LAB comme attestation réelle ou comme verdicts STRICT.
 
## WSL
bash NETAUDIT_TOPO_FINAL/run_final.sh ~/projet-6nlg/NETAUDIT_MV08
 
Le mode par défaut recalcule TTP et IR. Le mode --reference-ir réutilise les exports WSL validés. Les résultats avant, après et complémentaires restent séparés. Les 3 contrôles AAA locaux sont évalués à partir des preuves P4 qualifiées, de la politique liée et des lignes exactes. Les trois exceptions AUX sont fondées sur l'inventaire SHOW simulé déclaré complet. ACL MGMT entrante sur VTY vérifiée via TTP + IR; un nouveau SHOW CDP synthétique explicite le CDP actif => FAIL. uRPF non requis sur les liens internes par politique synthétique explicite (pas une exception générale CIS).
 
Résultats locaux attendus: CIS natif enrichi 15 UNKNOWN, CIS combiné 0 UNKNOWN (126 PASS, 48 FAIL, 87 NA, 9 manuels); NDTS natif 3 UNKNOWN, NDTS combiné 0 UNKNOWN (107 PASS, 3 FAIL, 45 NA). 107 UNKNOWN globaux NDTS inchangés. Aucune assertion réelle. Aucun moteur modifié. La passerelle n'est pas généralisée.
