# ksocle-immuable-app

Dépôt : <https://github.com/komavil/ksocle-immuable-app>. Le paquet Python et le wheel s'appellent `ksocle`.

Bibliothèque Python commune des applis k\* (kbmc, kassette, kigrate, kastel, kstore-vcenter, kyslog, kisk,
automation, kstore). Une seule implémentation, versionnée, que chaque appli embarque à une version figée.

*English version: [README.md](README.md).*

## Contenu

| Module | Rôle |
|---|---|
| `ksocle.kbak` | Fichier de sauvegarde de l'appli `.kbak` v1 : `KBAK1\n` + en-tête JSON + tar/zstd chiffré AES-256-GCM (clé scrypt N=2^18 r=8 p=1 depuis 0.5.0, 256 Mio par dérivation ; les fichiers écrits en N=2^15 se relisent, paramètres lus dans l'en-tête ; ligne d'en-tête en données authentifiées). API en flux (fichiers de toute taille), par dossier et en mémoire. Lecture bornée : seuls les paramètres scrypt de la norme sont admis (contrôlés avant la dérivation) et la taille décompressée est plafonnée (paramètre `limite`, `KBAK_MAX_DECOMPRESSE`, 8 Gio par défaut, jamais plus de la moitié de la place libre du dossier de travail). |
| `ksocle.destinations` | Destinations : dossier local, SMB 2/3, NFS v3 (libnfs, sans montage ni root), SFTP. Deux moteurs : `cli` (smbclient, sftp + sshpass — appliances Debian) et `python` (smbprotocol, paramiko avec empreinte d'hôte épinglée — conteneurs). Temps borné : une destination muette donne une erreur lisible. |
| `ksocle.appbackup` | Réglages, planification (quotidienne / hebdomadaire), rétention, et tout ce qui précède sous un seul nom. |
| `ksocle.acces` | TOTP (RFC 6238) avec anti-rejeu, URI otpauth, QR code (SVG), code d'enrôlement du premier démarrage, règles des comptes. |
| `ksocle.sceau` | Accès scellés (appliances sur le socle immuable, deux profils) : copie complète des comptes, secrets TOTP, jetons d'API et réglages OIDC / Active Directory gardée sur le disque système, comparée au démarrage et à chaque connexion. Une modification du disque de données machine éteinte est annulée et signalée ; un changement fait dans l'appli est scellé avant la réponse, ou annulé. Magasin SQLite ou propre à l'appli, moteur root ou accès direct. Sans effet hors d'une appliance. |
| `ksocle.maj` | Recherche de mise à jour (releases GitHub / GitLab, serveur HTTP), téléchargement, contrôle du paquet (SHA256SUMS, chemins). |
| `ksocle.conteneur` | Mode d'installation (`appliance`, `docker`, `kubernetes`, `autre`), commande de mise à jour de ce mode, annonce de l'image par la release (`<appli>-<version>-image.json` : image, version, empreinte) et client HTTP du service de mise à jour ksocle-maj (jeton relu dans un fichier à chaque appel, jamais dans une variable d'environnement). |
| `ksocle-maj/` | **ksocle-maj** (image séparée `ghcr.io/komavil/ksocle-maj`, bibliothèque standard seule) : seul détenteur de l'accès Docker, par son propre proxy filtrant du socket (même image ; méthode, chemin, requête et corps contrôlés pour un projet, un dépôt et ses services), dans le profil `maj` du compose de l'appli (désactivé par défaut). Il ne sait que passer les conteneurs d'un projet compose à une version plus récente de la même image (même dépôt, SemVer plus récente, empreinte annoncée par la release), attendre le healthcheck et revenir en arrière en cas d'échec. Bloc compose de référence : `ksocle-maj/compose-exemple.yml`. Détail : [docs/integration.md](docs/integration.md#mise-à-jour-en-docker--ksocle-maj). |
| `ksocle.apropos` | Données de l'À propos : version, auteurs, licence, slogan FR/EN. |
| `ksocle.cache` | `Cache-Control: no-cache` sur `/static/*` et la page d'entrée (`installer_cache(app)`, middleware ASGI pur) : après une mise à jour, le navigateur revalide chaque fichier d'interface (ETag / Last-Modified, 304 rapide) au lieu de faire tourner un ancien script gardé en cache heuristique. Un `Cache-Control` déjà posé par une route est conservé. |
| `ksocle.assistant` | Progression de l'assistant de configuration de l'appliance, ouvert par le bouton **Setup** de la barre du haut après le premier login : étapes communes (réseau, heure/NTP, DNS, accès et TOTP, sauvegarde de l'appli, syslog, alertes e-mail, mises à jour) plus les étapes propres à l'appli, pastille « 3/7 » (faites / total), reprise là où on l'a laissé, étapes facultatives écartables, vérification automatique de l'état réel, fin puis relance depuis le menu. Pur Python (deux profils), état dans un fichier JSON (0600, écriture atomique) ou dans la base de `ksocle.admin`. |
| `ksocle.cve` | CVE des paquets embarqués (deux profils) : comparaison des versions Debian (algorithme de dpkg), PEP 440 / semver, inventaire (dpkg, Python, SBOM CycloneDX : deb, PyPI, crates.io, npm…), JSON du Debian Security Tracker (téléchargé en entier, comparé sur place, lu en flux), OSV.dev (`querybatch` : seuls l'écosystème, le nom et la version partent ; https seulement) ou export OSV hors ligne, score CVSS v3.x et CVSS v4.0 (`ksocle.cvss4`, portage du calculateur de référence FIRST), scores CVSS des CVE Debian par OSV, VEX CycloneDX et OpenVEX, résumé, seuil bloquant. Outil de la chaîne de publication : `tools/scan-cve-sbom.py`. |
| `ksocle.coupure` | Coupure automatique de l'interface d'administration sur CVE des modules de connexion (PyJWT, httpx, h11, ldap3, qrcode + liste de l'appli), **désactivée par défaut** : version exacte embarquée comparée aux plages `ECOSYSTEM` d'OSV (PEP 440), CVE haute ou critique confirmée par un 2ᵉ contrôle 30 min plus tard, e-mail à deux adresses puis 503 sur l'interface (middleware ASGI le plus externe) et reset TCP sur ses ports (nftables, root), service rendu et canaux machine déclarés intacts ; remise en service **depuis la console seulement** (question o/N à chaque connexion, crochet `SOCLE_COUPURE` du socle immuable) ; état sur le disque de données, partie root hors de portée du service web. Doc : [docs/admin.md](docs/admin.md) « Coupure automatique », revue [docs/securite/coupure-cve-0.5.0.md](docs/securite/coupure-cve-0.5.0.md). |
| `ksocle.aide` | Menu d'aide de la barre du haut (deux profils, sans dépendance) : adresses des entrées *Site web*, *Prérequis*, *Documentation* et *Base de connaissances* pour chaque langue, dépôt public de l'appli par défaut (`https://github.com/komavil/<appli>`), autre base, surcharge par entrée (gabarits `{langue}` / `{appli}`, une adresse par langue) ou entrée masquée ; https seulement, tout le reste refusé avec un message clair au démarrage. |
| `ksocle.ports` | Page Ports : schémas et tableau des flux (`schema`, `logos` ; couleurs des thèmes sombre et clair communs, WCAG AA), jeu de tests commun (`essais`). |
| `ksocle/web/` | Interface commune : `charte/` (feuille de style commune, thèmes sombre et clair, page exemple ; règles dans `docs/charte.md`), `ports-view.js`, et `socle/` (écrans connexion, assistant, accès et sécurité avec un onglet par fonction — comptes locaux, double authentification, OIDC, Active Directory, jetons d'API, sessions et mots de passe —, seulement les fonctions que l'appli propose, onglets ARIA aux flèches du clavier, onglet ouvert gardé dans l'adresse `#/access?onglet=…` ; système, mises à jour, sécurité (CVE des paquets embarqués : sévérité, version corrigée, statut, justification VEX, filtres, contrôle quotidien, accord, import hors ligne ; état du durcissement), configuration, alertes, journal d'audit, À propos, sauvegarde de l'appli ; menu de gauche avec un groupe **Infrastructure** qui porte Ports, puis Administration ; thème clair/sombre détecté, français/anglais), plus `socle/aide.js` + `aide.css` (**menu d'aide** autonome ouvert depuis le logo et le nom de l'appli suivis d'un chevron : site web, Prérequis, Documentation, Base de connaissances dans un nouvel onglet ; ouverture au survol avec délais d'intention et de sortie, au clic, au toucher et au clavier — flèches, Début / Fin, première lettre, Échap qui rend le focus, Tab qui ferme —, motif ARIA bouton de menu, menu clair / sombre, français / anglais ; monté seul par `socle.js` avec les adresses de `/api/v1/auth/methods`, ou par l'attribut `data-ks-aide`), `socle/setup.js` + `setup.css` (bouton **Setup** autonome à halo doux qui respire — aucun avec `prefers-reduced-motion` —, atteignable au clavier, `aria-label`, caché quand toutes les étapes sont faites, et l'assistant de configuration dans le même cadre `.wiz` que l'assistant de premier démarrage ; exemple `charte/setup-exemple.html` ; exemple du menu et des onglets `charte/acces-exemple.html`). |
| `ksocle.admin` | Socle d'administration complet des applis FastAPI de notre réseau (profil « local ») : comptes locaux, connexion OIDC standard (Keycloak, Microsoft Entra ID, authentik, Authelia, Pocket ID, Zitadel, Okta, Google, Dex ou tout fournisseur OpenID Connect ; code d'autorisation + PKCE, test aller-retour « Tester la connexion », bouton « Se connecter avec … » sous le formulaire), Active Directory, jetons d'API, rôles, fonctions d'accès choisies par l'appli (`Appli.acces` : une fonction non proposée est refusée par l'API et n'a pas d'onglet), règles de session et de mot de passe données par l'API, « Fermer toutes les sessions » (`POST /api/v1/access/sessions/close`), page Sécurité (`/api/v1/security*` : contrôle des CVE avec l'accord de l'administrateur, désactivé par défaut ; alerte sur nouvelle CVE critique ou haute ; crochet de durcissement `socle.securite.durcissement` ; `code` / `state` OIDC masqués dans le journal d'accès d'uvicorn), journal d'audit chaîné, configuration exportable, alertes e-mail, planification et assistant de restauration, assistant de configuration (`GET` / `PUT /api/v1/setup/progress`, écran `#/setup`, bouton Setup, entrée « Assistant de configuration » du menu Administration), adresses du menu d'aide (`Appli.aide_base` / `<APPLI>_AIDE_BASE`, `Appli.aide`, `<APPLI>_AIDE_MASQUER` ; clé publique `aide` de `/api/v1/auth/methods` et `/api/v1/about`). Doc : [docs/admin.md](docs/admin.md). |

Profils : `local` = tout ; `client` = tout sauf `ksocle.admin` (socle léger des applis utilisées chez un client,
ex. kigrate). `ksocle.modules('client')`, `ksocle.exiger(profil, module)`.

## Intégration dans une appli

`python3 tools/construire-wheel.py` construit un wheel reproductible (bibliothèque standard seule, mêmes octets pour
le même arbre). `python3 tools/integrer.py <appli>/<paquet>/_vendor` l'extrait dans le paquet de l'appli, qui place
`_vendor/` en tête de `sys.path` : la même copie figée sert aux tests, aux OVA / ISO, aux archives de mise à jour et
aux images de conteneur, hors ligne, sans pip. `ksocle.integrite()` contrôle chaque fichier par le RECORD du wheel.
Détail : [docs/integration.md](docs/integration.md).

## Prérequis

Python ≥ 3.11, `cryptography`. Facultatifs : `zstandard` (sinon la commande `zstd`), `qrcode`, `smbprotocol` et
`paramiko` (moteur python), `smbclient` / `sftp` / `sshpass` (moteur cli), `libnfs` (NFS), et pour `ksocle.admin` :
`fastapi`, `httpx`, `PyJWT[crypto]`, `ldap3`, `PyYAML`.

## Tests

```
python3 -m pytest tests
KSOCLE_NAS_ENV=/chemin/nas.env python3 -m pytest tests   # + aller-retour réel SMB / NFS / SFTP
```

`tests/test_ksocle_maj.py` couvre ksocle-maj avec Docker simulé (mise à jour, échec de santé et retour arrière, image refusée, autre dépôt ou version plus ancienne, jeton, limites de taille, bloc compose de référence) ; `tests/test_ksocle_maj_revue.py` les corrections de la revue de sécurité (règles du proxy, mise à jour et retour arrière à travers le proxy, reprise d'une mise à jour coupée, serveur borné, images et actions épinglées) ; `tests/test_conteneur.py` le mode d'installation, l'annonce et le côté appli (bouton, refus, audit) ; `tests/test_maj_page.py` la page Mises à jour dans le navigateur (appliance, Docker avec et sans service, Kubernetes, retour arrière).

`tests/test_croise.py` lit les `.kbak` écrits par les implémentations publiées avant ksocle (une par lignée,
`tests/donnees/`) et vérifie que les implémentations de référence figées lisent les fichiers écrits par ksocle.
`tests/test_assistant.py` couvre l'assistant de configuration (Python, API, `setup.js` sous node s'il est présent).
`tests/test_acces_onglets.py` couvre les fonctions d'accès, les règles de session, « Fermer toutes les sessions », le
menu Infrastructure et les onglets de la page Accès & sécurité (`socle.js` sous node). Contrôle au navigateur et
captures : `tools/captures-acces.py`.
`tests/test_onglets_largeur.py` contrôle la barre d'onglets au navigateur à 1280 et 1024 px (une seule ligne, défilement
avec fondu du côté caché, onglet choisi au clavier ou par l'adresse ramené dans la vue, aucun décalage à la sélection).
`tests/test_cve.py`, `tests/test_securite.py` et `tests/test_securite_page.py` couvrent le moteur CVE, l'API et l'écran de la page Sécurité, et
`tools/scan-cve-sbom.py` sans aucun accès réseau (bases simulées) ; captures : `tools/captures-securite.py`.
`tests/test_coupure.py` couvre la coupure automatique sans réseau (base OSV simulée, serveur SMTP local jetable, nftables, systemctl et console simulés), dont un test de non-régression par constat de la revue ; `tests/test_coupure_page.py` l'onglet et le bandeau au navigateur ; captures : `tools/captures-coupure.py`.
`tests/test_aide.py` et `tests/test_aide_page.py` couvrent le menu d'aide (adresses, refus, clé de l'API, `aide.js` sous node et au navigateur : survol, clic, toucher, clavier, contraste) ; captures : `tools/captures-aide.py`.
`python3 tools/captures-setup.py` prend les captures du bouton Setup et de l'assistant (clair / sombre, français /
anglais, mouvement réduit) avec Playwright et contrôle l'accès clavier et le bouton caché à la fin.

## Licence

GNU Affero General Public License v3.0 ou ultérieure (`AGPL-3.0-or-later`), voir [LICENSE](LICENSE).
Auteurs : Gregory Roche, Claude Code.
