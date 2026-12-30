# ksocle-immuable-app

*[English version](README.md)*

La partie commune à toutes les applications serveur k\* : connexion, administration, sauvegarde, mises à jour et
apparence. Il n'y a rien à installer : chaque application la contient déjà.

## Ce qu'elle apporte à une application

| Fonction | En bref |
|---|---|
| **Connexion** | Comptes locaux, code à usage unique, Active Directory, connexion unique (Keycloak, Entra ID, Pocket ID et d'autres) |
| **Sauvegarde** | Sauvegarde chiffrée de l'application vers un dossier, SMB, NFS ou SFTP, à la main ou planifiée |
| **Mises à jour** | Prévient quand une nouvelle version existe et l'installe quand vous le demandez |
| **Sécurité** | Liste les failles connues des composants embarqués |
| **Mise en service** | Assistant au premier démarrage, ou fichier préparé à l'avance |
| **Alertes et journal** | Alertes par e-mail, syslog, historique des actions d'administration |
| **Interface** | Thèmes clair et sombre, français et anglais |

Toutes les applications ne proposent pas toutes les fonctions.

## Où elle tourne

- **Appliance** (ISO, OVA, image USB) : dans l'image de l'application, signée et en lecture seule, au-dessus de
  [socle-immuable-debian](https://github.com/komavil/socle-immuable-debian).
- **Docker** : dans l'image de l'application.

## Pour les développeurs

- [L'ajouter à une application](docs/integration.md)
- [Fonctions d'administration](docs/admin.md)
- [Fonctions des appliances](docs/appliance.md)
- [Journal des versions](CHANGELOG.md)

Dans le code, le paquet Python s'appelle `ksocle`.

## Licence

[AGPL-3.0-or-later](LICENSE). Auteurs : Gregory Roche, Claude Code.
