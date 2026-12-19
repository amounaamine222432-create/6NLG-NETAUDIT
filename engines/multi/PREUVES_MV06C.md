# Dix UNKNOWN nominaux restants : plan de qualification
Ne transmettre aucune valeur de secret, clé privée ni identifiant de connexion réel. Fournir séparément des sorties expurgées, datées, associées à l'équipement et la configuration, en environnement autorisé.

| Constructeur | Règle | Preuve manquante / méthode |
|---|---|---|
| Juniper | 2.1 | Revue du filtre RE, ordre, conditions, protocoles autorisés, attestation du périmètre IPv4/IPv6, tests d'accès autorisés et refusés. La source historique marque ce contrôle manuel. |
| Juniper | 4.9.1 | Inventaire IPv6/NDP effectif (dont interfaces link-local et routing instances); NA possible seulement si non-applicabilité démontrée. Sinon support SEND, politique et état des références PKI. |
| Juniper | 6.14 | Vérifier support par modèle/licence de la fonction, présence de la commande et preuve expurgée de l'état d'encryption des fichiers, sans fournir clé EEPROM. |
| Juniper | 6.23 | Applicabilité matérielle PIC console et attestation qu'un secret est réellement installé; hash fictif insuffisant. |
| Juniper | 6.3.2 | Tests AAA autorisés avec serveur joignable (refus d'identifiant local) puis panne simulée de laboratoire (fallback conforme à la politique); ne pas interrompre un service de production. |
| Juniper | 6.4.1 | Présence matérielle du port diagnostic et état d'authentification expurgé, sinon preuve de non-applicabilité. |
| Juniper | 6.8.2 | Inventaire de tous les serveurs et attestation non sensible de présence du secret pour chacun; test d'authentification autorisé. |
| Juniper | 6.9.1 | Processus de choix et validation du mot de passe root conformément à la politique, jamais le mot de passe ni une tentative de craquage de hash. |
| Fortinet | 2.4.8 | Licence FMWR/FMWP et version de la base attestées, inventaire des politiques local-in acceptant l'administration, validation de couverture des interfaces. |
| Fortinet | 3.3 | Inventaire ISDB réel et résolution des objets exigés, politiques deny entrant/sortant complètes avec ordre et journalisation, vérification des flux effectivement couverts. Les deux objets Tor historiques ne suffisent pas. |

Le maintien de ces UNKNOWN n'est pas un échec de test logiciel. Il évite de confondre une hypothèse de scénario avec une preuve d'audit. La configuration nominale Fortinet enrichie n'est pas une preuve de validité des licences AV/IoC; ces limites supplémentaires s'appliquent également aux PASS statiques 4.2.3 et 5.1.1.
