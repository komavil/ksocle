# ksocle-immuable-app — socle d'administration commun, `ksocle.admin` (profil « local »)

> Origine : `site/app/socle/` de kyslog 1.6.0-1.6.2 (repris tel quel par kisk et automation), déplacé dans ksocle 0.1.0.
> Les chemins `ksocle/admin/X.py` ci-dessous sont devenus `ksocle/admin/X.py`, et `ksocle/web/socle/` est
> devenu `ksocle/web/socle/` (copié dans le dossier statique de l'appli à la construction : `ksocle.copier_web()`).
> `ksocle.admin.kbak` et `ksocle.admin.destinations` ne contiennent plus de format ni de transport : ce sont des
> adaptateurs vers `ksocle.kbak` et `ksocle.destinations` (moteur `python`), qui gardent les clés de refus `appbackup.*`.

Le socle implémente, une seule fois, la norme d'administration des applis locales : premier démarrage, accès
(comptes locaux à TOTP facultatif, OIDC standard — Keycloak, Entra ID, Pocket ID, authentik… —, Active Directory, passerelle SSO, jetons d'API), rôles
`reader ⊂ operator ⊂ admin`, journal d'audit chaîné, configuration exportable/importable avec révisions, alertes
e-mail, mises à jour, sauvegarde de l'application (.kbak), page Système, À propos, menu utilisateur (langue et thème choisis par le navigateur).
kyslog est la première appli qui l'utilise ; kisk et automation le reprennent tel quel.

## Contenu

| Fichier | Rôle |
|---|---|
| `ksocle/admin/__init__.py` | `Appli` (identité et variables `<APPLI>_*`), `Socle` (assemble tout), règles de rôle `REGLES_SOCLE` |
| `ksocle/admin/messages.py` | messages d'erreur FR/EN par clé stable (`{"detail", "key"}`), langue de la requête |
| `ksocle/admin/stockage.py` | tables `socle_*` (réglages, comptes, jetons, audit, révisions, problèmes) dans la base SQLite de l'appli ; migration 1.x |
| `ksocle/admin/acces.py` | enrôlement, assistant, connexion en deux temps, comptes locaux, TOTP, jetons, OIDC standard (flux, test de connexion), AD (ldap3), secours console |
| `ksocle/admin/oidc.py` | fournisseurs OIDC préréglés, lecture des claims (chemin imbriqué), vérification de l'id_token, claims masqués |
| `ksocle/admin/audit.py` | journal chaîné SHA-256, vérification de la chaîne |
| `ksocle/admin/config.py` | sections exportables, YAML, secrets chiffrés (scrypt + AES-GCM), aperçu, application avec retour arrière, révisions |
| `ksocle/admin/alertes.py` | problèmes, e-mails (relais SMTP, Gmail, Microsoft 365, Outlook.com, OAuth 2.0 XOAUTH2), rapport du jour |
| `ksocle/admin/maj.py` | vérification des releases (GitHub, GitLab, serveur HTTP, aucune), À propos |
| `ksocle/admin/systeme.py` | page Système (machine, heure, NTP, certificat) |
| `ksocle/admin/securite.py` | page Sécurité : CVE des paquets embarqués (inventaire, bases Debian / OSV, VEX, alerte), durcissement |
| `ksocle/admin/journal.py` | filtre du journal d'accès d'uvicorn (`code` / `state` OIDC masqués) |
| `ksocle/admin/lecture.py` | lecture bornée des réponses httpx (aucune compression, octets bruts comptés, durée bornée) : OIDC, mises à jour, alertes OAuth |
| `ksocle/demarrage.py` | erreur fatale au démarrage (base illisible, migration refusée, port pris, configuration invalide) déclarée au journal du système : l'appliance revient aussitôt à la version précédente ; `ErreurFatale(cause, message)` pour celles de l'appli |
| `ksocle/cve.py` | moteur commun (profils local et client) : versions dpkg / PEP 440 / semver, inventaire, SBOM, Debian Security Tracker, OSV, VEX, rapport ; utilisé aussi par `tools/scan-cve-sbom.py` |
| `ksocle/cvss4.py` | score de base CVSS v4.0 (portage du calculateur de référence FIRST / Red Hat, avis BSD repris) |
| `ksocle/admin/routes.py` | routes `/api/v1/*` communes, alias 1.x, middleware (CSRF, identité, rôle, langue, en-têtes) |
| `ksocle/admin/kbak.py`, `destinations.py`, `sauvegarde.py` | sauvegarde de l'application (.kbak), destinations, planification, restauration |
| `ksocle/admin/ctl.py` | console `<appli>-ctl enroll-code [--new] \| reset-admin \| version` |
| `ksocle/web/socle/prefs.js` | langue et thème du navigateur (`localStorage` `<appli>.lang` / `<appli>.theme`), posés avant le rendu |
| `ksocle/web/socle/i18n.js` | textes FR/EN du socle ; `{appli}` remplacé au chargement par le `data-appli` de `<html>` |
| `ksocle/web/socle/socle.js` | écrans : connexion, assistant, Accès & sécurité (un onglet par fonction, onglet gardé dans l'adresse), Système, Mises à jour, Sécurité, Configuration, Alertes, Journal d'audit, À propos, Mon compte, menu utilisateur, groupes Infrastructure (Ports) et Administration du menu de gauche |
| `ksocle/web/socle/socle.css` | compléments de style à la charte |
| `ksocle/aide.py`, `ksocle/web/socle/aide.js` + `aide.css` | menu d'aide ouvert depuis le logo et le nom de l'appli (Site web, Prérequis, Documentation, Base de connaissances) : adresses, validation, bouton et menu accessibles |

Dépendances Python : `fastapi`, `httpx`, `PyJWT[crypto]` (fournit `cryptography`), `ldap3`, `qrcode`, `PyYAML`, `zstandard`, `smbprotocol`, `paramiko` —
celles de `site/requirements.txt`.

## Reprendre le socle dans une appli (kisk, automation)

1. **Figer** ksocle dans l'appli (`docs/integration.md` : wheel dans `vendor/`), importer `ksocle.admin` (plus de
   copie du package) et copier `ksocle/web/socle/` dans ses fichiers statiques à la construction (`ksocle.copier_web`),
   ou les servir directement depuis la copie figée, montés **avant** le dossier statique de l'appli (façon de kyslog
   1.7.0, kisk 1.7.0 et automation 1.2.0) :
   ```python
   app.mount("/static/socle", StaticFiles(directory=Path(ksocle.chemin_web()) / "socle"), name="ksocle-socle")
   @app.get("/static/ports-view.js", include_in_schema=False)
   def ports_view():
       return FileResponse(Path(ksocle.chemin_web()) / "ports-view.js", media_type="text/javascript")
   ``` Ne pas les modifier dans l'appli : une correction se fait dans ksocle (nouvelle version), puis chaque appli fige la nouvelle version.
2. **Assembler** dans le `main.py` de l'appli :
   ```python
   from ksocle.admin import Appli, Socle
   appli = Appli.depuis_env("kisk", VERSION, base=DONNEES / "kisk.sqlite")   # lit KISK_DONNEES, KISK_ADMIN_USER…
   socle = Socle(appli, TITRES_ALERTES)          # titres FR/EN des problèmes propres à l'appli (facultatif)
   socle.publiques |= {"/api/v1/health"}         # routes publiques de l'appli
   socle.alias_1x |= {"/api/sante"}              # anciens chemins servis une version (en-tête Deprecation)
   socle.regles.append((("GET",), "/api/v1/items", "reader"))   # rôles propres, avant les règles du socle
   socle.config.section("settings", lire, ecrire, schema)       # réglages de l'appli dans l'export
   socle.alertes.verifier = problemes_appli      # () -> [{"cle", "niveau", "code", "params"}]
   socle.alertes.rapport_texte = rapport_appli   # (langue) -> (titre, texte)
   socle.ports = lambda: {...}                   # données de la page Ports (facultatif)
   # fonctions d'accès proposées (onglets de la page Accès & sécurité) : Appli(..., acces=("comptes", "totp",
   # "oidc", "ad", "jetons", "sessions")) ; défaut toutes ; une fonction absente est refusée par l'API (404)
   socle.installer(app)                          # routes + middleware, après la création de l'app FastAPI
   ```
   Dans le `lifespan` : `socle.demarre = time.time()`, puis lancer `socle.maj.boucle()` et `socle.alertes.boucle()`.
   Par défaut une route `/api/*` non listée demande `reader` en lecture et `admin` en écriture.
3. **Console** : un module `app/ctl.py` qui appelle `socle.ctl.main(_appli())`, installé dans l'image comme
   `/usr/local/bin/<appli>-ctl` (voir le `Dockerfile` de kyslog).
4. **Interface** : dans `index.html`, `<html data-appli="kisk">`, charger `socle/prefs.js` dans `<head>` (avant la
   feuille de style), puis `socle/i18n.js` après le dictionnaire de l'appli et `socle/socle.js` avant `app.js`.
   L'appli fournit les fonctions du noyau commun à la charte (`$`, `$$`, `esc`, `t`, `tn`, `nf`, `api` avec
   `ErreurApi {status, cle}`, `toast`, `copier`, `champJetons`, `htmlChargement`, `htmlErreur`, `fmtDateHeure`,
   `relatif`, `estAnnulation`, `octets`, `MOI`, `aLeRole`, `LANGUE`) — voir `static/noyau.js` de kyslog — et pose :
   ```js
   window.SOCLE = { appli: 'kisk', accueil: '#/inventaire', marque: grand => '…html…', fonctions: ['…', '…'] };
   ```
   Le routeur de l'appli ajoute `SOCLE_ECRANS` à ses écrans, remplit le menu avec `socleNavAdmin()` (groupe
   « Infrastructure » avec Ports, puis « Administration » ; `{ infra: false }` + `socleNavInfra({ titre: false })` si
   l'appli a déjà sa section Infrastructure), passe la requête de l'ancre à l'écran (`ctx.params`, ex.
   `#/access?onglet=totp`) et remplit le menu utilisateur avec `remplirMenuUtilisateur()` ; à l'ouverture il appelle
   `/api/v1/auth/methods`, puis `ecranAssistant` si `needs_enrollment`, sinon `ecranConnexion`.
5. **Déploiement** : variables `<APPLI>_ADMIN_USER` (défaut `<appli>-admin`), `<APPLI>_ADMIN_PASSWORD_FILE`
   (secret Docker, saute l'assistant), `<APPLI>_ADMIN_TOTP`, `<APPLI>_ADRESSE_ANNONCEE`, `<APPLI>_CLE_PASSERELLE`,
   `<APPLI>_REAUTH_PASSERELLE` (ksocle 0.5.2 : `1` = gestes sensibles permis à la passerelle sans nouvelle preuve),
   `<APPLI>_DEPOT_MAJ`, `<APPLI>_AIDE_BASE` et `<APPLI>_AIDE_MASQUER` (menu d'aide, voir plus bas),
   `<APPLI>_APPLIANCE=1` (appliance sans Docker : l'aide du code renvoie à la console). Le code d'enrôlement est écrit dans `<données>/secrets/enroll-code` et dans les journaux
   (« Code d'enrôlement / Enrolment code »).
6. **Migration** : `Stockage.migrer_v1()` reprend le compte local, Keycloak et AD d'une appli 1.x de la charte
   (table `comptes_locaux` et réglages d'accès de kyslog 1.4) ; pour une autre structure : « Appli qui a déjà son
   administration », plus bas.
7. **Tests** : reprendre `site/tests/test_socle.py` et `site/tests/test_acces.py` en remplaçant `kyslog` par le
   nom de l'appli, et `site/tests/test_socle_neutre.py` tel quel (il localise le socle par le package `app`).

## Sauvegarde de l'application (1.6, norme `docs/norme-sauvegarde-applis.md` du workspace)

Fichiers : `ksocle/admin/kbak.py` (format `.kbak` v1 commun, lecture / écriture en flux), `destinations.py` (dossier
local, SMB 2/3 `smbprotocol`, NFS v3 `libnfs` par ctypes, SFTP `paramiko` à clé d'hôte épinglée), `sauvegarde.py`
(collecte de tout `<données>` sauf `appbackup/` et les exclusions, SQLite par l'API de sauvegarde, planification,
rétention, alertes, syslog, restauration), routes `/api/v1/appbackup/*` et `/api/v1/setup/restore/*`, page
`#/appbackup` (après Configuration), étape « Sauvegarde » et « Restaurer une sauvegarde » de l'assistant, tuile
`htmlTuileSauvegarde()` / `remplirTuileSauvegarde(el, signal)` pour le tableau de bord de l'appli.

Dans l'appli :
```python
from .socle import Appli, Socle, restauration_au_demarrage
restauration_au_demarrage(DONNEES, exclure=[...], extras={...})   # AVANT d'ouvrir les bases : applique une restauration en attente
socle.sauvegarde.exclure = ["workspace/*"]          # motifs relatifs à <données> (facultatif, mêmes que ci-dessus)
socle.sauvegarde.extras = {"scripts": Path(...)}    # sources hors <données> (lecture seule : rendues à part à la restauration)
socle.sauvegarde.options_schema = {...}             # options propres (booléen / entier) affichées dans la page
socle.sauvegarde.elaguer = f                        # (rel, copie sqlite, options) : élaguer la copie (ex. vieux journaux)
socle.sauvegarde.decrire = f                        # (racine) -> [(libellé fr, libellé en, nombre)] pour l'aperçu
# lifespan : asyncio.create_task(socle.sauvegarde.boucle())
```
**Version d'une sauvegarde** (ksocle 0.5.7) : l'en-tête porte `generation` (`ksocle/version.py`). Les numéros sont repartis de 0.0.1-alpha :
un fichier sans génération vient d'une version d'avant et se restaure, même s'il dit 1.9.1 ; à génération égale, une version plus récente que
celle installée est refusée ; une génération inconnue aussi. C'est la voie de reprise d'une installation d'avant : nouvelle installation,
puis restauration.

**Clé de signature des sessions** (`secrets/session.key`, ksocle 0.5.2) : jamais dans un `.kbak`
(`EXCLUS_SECRETS`, listée dans `exclus` de `meta.json`) — qui a la sauvegarde et sa phrase forgeait un cookie de
session administrateur (revue kuvago 0.1.0, KV-ATK-06). Une sauvegarde plus ancienne qui la contient se restaure sans
elle (ni refus, ni pose) ; toute restauration efface la clé en place, l'appli en tire une neuve au démarrage :
**toutes les sessions ouvertes avant la restauration sont fermées** (reconnexion).
Image : paquet `libnfs13` (bookworm) ou `libnfs14` (trixie), Python `zstandard`, `smbprotocol`, `paramiko`.
Le conteneur doit redémarrer seul (`restart: unless-stopped`) : la restauration arrête le processus.
Tests : `site/tests/test_sauvegarde.py` tel quel (destinations réelles si `APPBACKUP_TEST_HOST` est défini).

## Connexion OIDC standard (ksocle 0.5.0)

Onglet **OIDC** de la page Accès & sécurité (ex-« Keycloak »), étape « Connexion OIDC » de l'assistant de premier
démarrage et de l'assistant de configuration (`#/access?onglet=oidc`). Le flux est le même pour tous les
fournisseurs : OpenID Connect Core 1.0, « authorization code » + PKCE S256, découverte
`<émetteur>/.well-known/openid-configuration`.

### Fournisseurs préréglés

Choisir un fournisseur ne fait que **préremplir** le formulaire (`ksocle/admin/oidc.py`, `FOURNISSEURS`) ; tout reste
modifiable. Un modèle d'émetteur avec `{…}` est refusé tel quel (`acces.oidc_modele`).

| Fournisseur | Émetteur (modèle) | Portées | Groupes / rôles | Nom | Particularités |
|---|---|---|---|---|---|
| Keycloak | `https://{hôte}/realms/{realm}` | `openid profile email` | `groups` (mapper « Group Membership » ; « Full group path » vaut vrai par défaut → `/groupe` ; `realm_access.roles`, `resource_access.{client_id}.roles` possibles) | `preferred_username` | client confidentiel ; post-logout à déclarer |
| Microsoft Entra ID | `https://login.microsoftonline.com/{tenant-id}/v2.0` | `openid profile email` | `groups, roles` : `groups` = identifiants d'objet (GUID) si le manifeste l'émet, `roles` = rôles d'application | `preferred_username` (ou `upn` en claim facultatif) | au-delà de 200 groupes le jeton porte `_claim_names` / `hasgroups` (« overage ») : refus explicite `auth.oidc_depassement` ; n'annonce que `client_secret_post` et `private_key_jwt` ; tenant précis obligatoire (`/common` annonce un émetteur modèle `{tenantid}`, refusé) |
| authentik | `https://{hôte}/application/o/{slug}/` (**slash final**) | `openid profile email` | `groups` (portée `profile`) | `preferred_username` | sans clé de signature choisie il signe en **HS256** avec le secret du client : refusé, choisir un certificat |
| Authelia | `https://{hôte}` | `openid profile email groups` | `groups` — par défaut dans **UserInfo**, pas dans l'id_token : ksocle lit UserInfo quand un claim manque | `preferred_username` | pas d'`end_session_endpoint` : déconnexion locale seule |
| Pocket ID | `https://{hôte}` (`APP_URL`) | `openid profile email groups` | `groups` | `preferred_username` | connexion par passkeys chez Pocket ID ; client public possible (PKCE imposé) |
| Zitadel | `https://{instance}.zitadel.cloud` (ou domaine propre) | `openid profile email urn:zitadel:iam:org:projects:roles` | `urn:zitadel:iam:org:project:roles` (objet `{rôle: {org: domaine}}` : les clés sont prises comme rôles) | `preferred_username` | rôles du projet à émettre dans l'id_token |
| Okta | `https://{org}.okta.com/oauth2/default` (serveur d'autorisation personnalisé) | `openid profile email groups` | `groups` (claim à créer, filtre de groupes) | `preferred_username` | sign-out redirect URI à déclarer |
| Google | `https://accounts.google.com` | `openid profile email` | **pas de claim de groupes** : `email, hd` → autoriser des adresses ou un domaine Workspace (`hd`) ; `email` ignoré si `email_verified` est faux | `email` | `iss` accepté avec ou sans `https://` (doc Google) ; pas de déconnexion chez Google |
| Dex | `https://{hôte}/dex` (valeur `issuer:` de sa configuration) | `openid profile email groups` | `groups` (si le connecteur en fournit) | `preferred_username` | `end_session_endpoint` seulement si `DEX_SESSIONS_ENABLED=true` |
| autre (OIDC standard) | à saisir | `openid profile email` | `groups` | `preferred_username` | — |

Sources (consultées le 2026-12-27) : Keycloak
<https://www.keycloak.org/docs/latest/server_admin/index.html>, <https://www.keycloak.org/securing-apps/oidc-layers>,
`GroupMembershipMapper.java` du dépôt keycloak/keycloak ; Entra ID
<https://learn.microsoft.com/en-us/entra/identity-platform/v2-protocols-oidc>,
<https://learn.microsoft.com/en-us/entra/identity-platform/id-token-claims-reference>,
<https://learn.microsoft.com/en-us/entra/identity-platform/optional-claims-reference> ; authentik
<https://docs.goauthentik.io/add-secure-apps/providers/oauth2/> ; Authelia
<https://www.authelia.com/integration/openid-connect/introduction/>,
<https://www.authelia.com/integration/openid-connect/openid-connect-1.0-claims/>,
<https://www.authelia.com/configuration/identity-providers/openid-connect/clients/> ; Pocket ID
<https://pocket-id.org/docs/guides/scopes-and-claims>, <https://pocket-id.org/docs/guides/clients>,
<https://pocket-id.org/docs/reference/oidc>, <https://pocket-id.org/docs/guides/client-authentication> ; Zitadel
<https://zitadel.com/docs/apis/openidoauth/claims>, <https://zitadel.com/docs/apis/openidoauth/scopes>,
<https://zitadel.com/docs/apis/openidoauth/endpoints> ; Okta <https://developer.okta.com/docs/concepts/auth-servers/>,
<https://developer.okta.com/docs/guides/customize-tokens-groups-claim/main/>,
<https://developer.okta.com/docs/guides/sign-users-out/main/> ; Google
<https://developers.google.com/identity/openid-connect/openid-connect> ; Dex
<https://dexidp.io/docs/configuration/custom-scopes-claims-clients/>, `server/discovery/discovery.go` du dépôt
dexidp/dex. Non vérifié dans une source officielle : slash final de l'émetteur de Keycloak, Authelia, Pocket ID et
Zitadel (ksocle compare à la valeur annoncée par la découverte, sans la reconstruire) ; algorithme par défaut de
Zitadel et d'Okta.

### Réglage (`PUT /api/v1/access/oidc`, administrateur)

| Champ | Valeurs |
|---|---|
| `fournisseur` | `keycloak`, `entra`, `authentik`, `authelia`, `pocketid`, `zitadel`, `okta`, `google`, `dex`, `autre` |
| `nom_affiche` | nom du bouton « Se connecter avec … » (60 caractères ; vide = nom du fournisseur) |
| `emetteur` | `https://…` (http seulement vers localhost) ; comparé à l'octet près à l'`issuer` de la découverte |
| `client_id`, `secret` | `secret` écrit dans `<données>/secrets/oidc-client-secret` (0600), jamais renvoyé (`secret_defini`) ; refusé s'il commence ou finit par un espace ; écrit seulement si tout le réglage est valide ; effacé au passage en client public |
| `type_client` | `confidentiel` (secret) ou `public` (PKCE seul, aucun secret envoyé) |
| `auth_client` | `auto` (`client_secret_post` s'il est annoncé, sinon `client_secret_basic`), `client_secret_basic`, `client_secret_post` |
| `portees` | séparées par des espaces, `openid` obligatoire |
| `claim_groupes` | 1 à 5 chemins séparés par des virgules : `groups`, `roles`, `realm_access.roles`, `resource_access.{client_id}.roles`, `urn:zitadel:iam:org:project:roles` ; valeur tableau, chaîne ou objet (ses clés) |
| `claim_utilisateur` | `preferred_username`, `email`, `upn`, `sub` ou autre chemin ; à défaut `email` puis `sub` |
| `groupes_admin` / `groupes_operateur` / `groupes_lecture` | identifiants (nom, `/chemin`, GUID Entra, rôle) ou `{"id": …, "libelle": …}` ; libellés rendus dans `libelles` |
| `ca_pem` | autorité privée du fournisseur, certificats PEM (20 000 caractères au plus, clé privée refusée). Renseignée, elle est la seule reconnue, pour la découverte, les clés, le jeton et UserInfo ; vide : autorités par défaut. La chaîne et le nom du serveur sont toujours vérifiés, aucun réglage ne l'évite. La changer demande de ressaisir le secret du client (`acces.oidc_secret_cible`), comme changer d'émetteur |
| `url_publique` | base de la redirect URI `<base>/auth/callback` et du post-logout `<base>/` ; **obligatoire pour activer** (`acces.oidc_url_publique`) — un réglage d'avant 0.5.0 sans URL publique marche encore (base déduite de la requête) mais le test le signale |

Ancien réglage « Keycloak » (ksocle ≤ 0.4 : ni `fournisseur` ni `type_client`) : relu sans perte comme
`fournisseur = keycloak`, client confidentiel (`oidc_migrer`), y compris dans l'export de configuration.

Correspondance des groupes : comparaison sans casse (NFKC + casefold), `/` de tête ignoré. Pour Keycloak (et l'AD),
le dernier segment d'un chemin compte aussi (`/parent/dl-x` = `dl-x`) ; pour les autres fournisseurs, où un
utilisateur peut parfois nommer ses propres groupes, seul le chemin complet compte. `email` n'est retenu comme valeur
que si `email_verified` vaut `true` (booléen). Le cookie de session ne garde que les groupes qui donnent un rôle
(50 au plus).

### Tester la connexion

`POST /api/v1/access/oidc/trial` (administrateur ; assistant : `POST /api/v1/setup/access/trial` + session) renvoie
l'URL d'un **vrai aller-retour** (`prompt=login`) sur le réglage enregistré, même inactif. Le retour n'ouvre aucune
session : la fenêtre affiche « Test terminé » et la page lit une seule fois `GET /api/v1/access/oidc/trial`
(`/api/v1/setup/access/trial/result`) : utilisateur, groupes / rôles trouvés et par quels chemins, rôle obtenu,
avertissements (`aucun_claim`, `depassement`, `aucun_role`), claims reçus avec `nonce`, `sid`, `at_hash`, `jti`… masqués
et longueurs bornées. Le résultat n'est lisible que par son demandeur, 10 minutes ; aucun jeton n'est renvoyé,
gardé ni journalisé (audit `access.oidc_test` : utilisateur et rôle seulement). `POST /api/v1/access/oidc/test` reste
le contrôle de la découverte seule (émetteur, PKCE, algorithmes, méthode d'authentification du client).

### Fin d'une session

Une session (cookie signé) cesse de valoir : à la déconnexion (elle seule ; gardé en base jusqu'à son expiration), quand
l'empreinte du mot de passe de son compte change par n'importe quelle voie (la session qui l'a changé est rouverte aussitôt),
à la fermeture de toutes les sessions, à la suppression du compte. Un cookie d'avant ksocle 0.5.6 n'a pas ces marques : il
est refusé, une reconnexion suffit.

### Retour à une version d'avant la reprise

La version d'avant relit ses anciennes tables : anciens comptes et mots de passe de nouveau valables. Une appli dont la version
publiée peut revenir ainsi (retour A/B, réinstallation sur le même disque de données) doit l'empêcher ou le dire dans sa
documentation, avec la voie sûre : un `.kbak` d'avant la mise à jour, restauré dans la version d'avant.

### Anciens chemins 1.x

`Appli.alias_1x` : `None` (défaut) les sert, sauf si l'appli a une `reprise` ; `True` / `False` force. Ils suivent les mêmes
règles que `/api/v1` : jeton d'API refusé pour les réglages d'accès, identité redemandée si `confirmer_acces`, trace au journal.

### Ré-authentification d'une session OIDC (geste sensible d'une appli)

Pour un geste sensible (valider ou appliquer une correction, couper une protection…), l'appli peut exiger une
**nouvelle connexion chez le fournisseur** d'un compte connecté par OIDC (revue konfora 0.1.0, KF-APP-04) :

- `POST /api/v1/auth/reauth/oidc` (tout compte connecté, session OIDC seulement, sinon 400
  `auth.reauth_oidc_inutile`) rend `{"url"}` : URL d'autorisation avec `prompt=login` et `max_age=0`, à ouvrir dans une
  fenêtre à part (même cookie de liaison que la connexion) ;
- au retour, **aucune session n'est ouverte** : la fenêtre affiche « Confirmation d'identité terminée » ; l'id_token est
  vérifié comme à la connexion, puis le compte doit être **celui de la session** (`auth.reauth_oidc_autre` sinon) et
  `auth_time` exigé, postérieur à la demande (120 s de tolérance d'horloge ; `auth.reauth_oidc_ancienne` sinon :
  un fournisseur qui ne redemande pas la connexion est refusé) ; audit `auth.reauth` (ok / échec) ;
- la preuve est gardée **5 minutes pour cette session seulement** (clé = compte, méthode et date d'ouverture de la
  session : un autre navigateur du même compte ne peut pas s'en servir) ; `GET /api/v1/auth/reauth/oidc` rend
  `{"confirme", "attente", "echec", "detail"}` sans la consommer (la page interroge pendant que la fenêtre est
  ouverte) ;
- côté appli : `socle.acces.oidc_reauth_consommer(identite, request.cookies)` → `True` une seule fois (un geste),
  puis il faut recommencer. Refus conseillé quand il manque : 401 `auth.reauth_oidc`, que l'interface traite en
  ouvrant la fenêtre puis en rejouant le geste.

### Ré-authentification et gestes réservés à une personne (ksocle 0.5.2)

Défauts relevés par la revue de sécurité de kuvago 0.1.0 et corrigés dans le socle (toutes les applis) :

- **Ré-authentification de chaque façon de se connecter** : `socle.acces.reauth(identite, valeur, cookies, ip)`
  (appelée par les routes du socle : suppression d'un compte, fermeture des sessions, application et retour d'une
  configuration, restauration, mise à jour, réglages de sécurité et de la coupure ; utilisable par l'appli pour ses
  propres gestes) :

  | Connexion | Preuve exigée | Refus |
  |---|---|---|
  | compte local | mot de passe ou code TOTP (`confirmation`) | 401 `auth.reauth` |
  | Active Directory | mot de passe, vérifié par liaison LDAP du compte de la session | 401 `auth.reauth` (503 si l'annuaire est injoignable) |
  | OIDC | nouvelle connexion chez le fournisseur (preuve à usage unique, ci-dessus) | 401 `auth.reauth_oidc` |
  | passerelle SSO (`<APPLI>_CLE_PASSERELLE`) | aucune possible : **refusée par défaut** ; `<APPLI>_REAUTH_PASSERELLE=1` la permet (la passerelle répond alors de l'identité) | 403 `auth.reauth_passerelle` |
  | jeton d'API | jamais : une personne est exigée | 403 `auth.humain_requis` |
  | développement (`<APPLI>_SANS_CLE=1`) | aucune | — |

  Essais freinés par adresse (429 `auth.trop_essais`), chaque échec écrit dans l'audit (`auth.refus`, motif
  `reauth`). L'interface du socle (`avecReauth`) demande le mot de passe ou ouvre la fenêtre du fournisseur selon la
  réponse, puis rejoue le geste.
- **Jetons d'API exclus des gestes d'administration** : le garde du socle refuse un `Authorization: Bearer` (403
  `auth.humain_requis`) sur les routes de `HUMAINS_SOCLE` (`ksocle/admin/__init__.py`) — en lecture comme en
  écriture : `/api/v1/access*` (comptes, rôles, TOTP, jetons, OIDC, AD, sessions), `/api/acces/*`, `/api/v1/appbackup*`
  (création, téléchargement et restauration d'un `.kbak`), `/api/v1/setup*` ; en écriture : `/api/v1/me*`,
  `/api/v1/config/export` (avec secrets), `/config/preview`, `/config/apply`, `/config/revisions/*`,
  `/api/v1/updates/source`, `/updates/apply`, `/api/v1/security/settings`, `/security/import`, `PUT
  /api/v1/security/cutoff`, `PUT /api/v1/alerts`, `/alerts/secret`, `/alerts/oauth`. Restent permis : lectures d'état
  (système, audit, alertes, export sans secrets), vérification des mises à jour, acquittement d'un problème.
  L'appli ajoute ses propres gestes : `socle.humains.append((("POST",), "/api/v1/plans/", False))` (méthodes ou
  `None`, préfixe, exact) ; `socle.humain_requis(methode, chemin)` dit si une route est réservée.

### Déconnexion chez le fournisseur (ksocle 0.5.1)

`POST /api/v1/auth/logout` d'une session OIDC rend `{"redirection"}` : l'`end_session_endpoint` de la découverte avec
`id_token_hint`, `client_id` et `post_logout_redirect_uri=<url_publique>/` (OpenID Connect RP-Initiated Logout 1.0
§ 2). Avec `id_token_hint`, le fournisseur sait quelle session fermer et renvoie vers l'appli **sans demander de
confirmation** (Keycloak la demandait faute de hint) ; il ne le fait que si `post_logout_redirect_uri` est déclarée
dans le client (Keycloak : « Valid post logout redirect URIs »). Sans `end_session_endpoint` (Authelia, Google) :
déconnexion locale seule.

L'id_token (tel que reçu et vérifié à l'ouverture de la session) est gardé **en mémoire du serveur seulement** : le
cookie de session n'en porte qu'une référence aléatoire (`sid`, signée avec le cookie), il n'est renvoyé par aucune
route (sauf dans l'URL de déconnexion, qui le porte au fournisseur), n'est jamais écrit dans l'audit, et le journal
d'accès masque `id_token_hint`. Il est **oublié** à la déconnexion, à la fermeture de toutes les sessions
(`reset-admin`, génération de session), au bout de 24 h, et au redémarrage du service ; au-delà de 8 Kio il n'est pas
gardé (URL trop longue pour les reverse-proxys) ; 1000 sessions OIDC au plus (la plus ancienne cède sa place).
Session sans id_token gardé (ouverte avant cette version, service redémarré, jeton trop long) : même URL **sans**
hint, le fournisseur demande alors confirmation. « Tester la connexion » et la ré-authentification ne gardent aucun
jeton.

### Sécurité

- `state` (usage unique, 10 min), `nonce` (comparé à l'id_token), PKCE S256 ; le `state` est **lié au navigateur**
  par le cookie `<cookie>_oidc` (aléatoire, HttpOnly, SameSite=Lax, `Path=/auth/`, 10 min ; seul son SHA-256 est
  gardé côté serveur) : un lien de retour ouvert dans un autre navigateur est refusé (login CSRF, RFC 6749 § 10.12).
  La redirect URI vient de `url_publique`, est mémorisée avec le `state` et réutilisée à l'échange du code ;
  paramètre `iss` du retour comparé à l'émetteur, et exigé si la découverte annonce
  `authorization_response_iss_parameter_supported` (RFC 9207). 20 connexions en cours au plus par adresse IP, 1000
  en tout (la plus ancienne cède sa place).
- Retour `?error=` : seuls les codes de la RFC 6749 / OIDC Core sont affichés, jamais un texte libre.
- id_token : signature asymétrique seulement (RS/PS/ES/EdDSA, jamais `HS*` ni `none`), parmi les algorithmes
  annoncés ; clé choisie par `kid` dans le JWKS (relu une fois si la clé est inconnue, au plus une fois par minute) ;
  clés de chiffrement (`use: enc`) et clés d'un autre type que l'algorithme écartées ; JWKS mal formé = 503 ;
  `iss` exact, `aud` = client, `azp` = client s'il est présent (exigé si plusieurs audiences), `exp`, `iat`, `sub`
  exigés, 60 s de tolérance d'horloge.
- UserInfo n'est lu que si un claim réglé manque, et retenu seulement si son `sub` est celui de l'id_token ;
  l'id_token garde la priorité.
- Découverte : émetteur annoncé identique, émetteur et points d'entrée en `https` (http seulement vers localhost),
  revérifiés à chaque usage ; échec gardé 60 s ; aucune compression demandée (`Accept-Encoding: identity`), réponse
  compressée refusée sans être décodée, octets reçus comptés en flux et coupés au-delà de 1 Mio
  (`ksocle/admin/lecture.py`, KF-SYS-03), durée totale bornée (10 / 15 s), sans suivre de redirection.
- Le secret du client n'est jamais renvoyé au navigateur ; le journal d'audit masque toute clé qui ressemble à un
  secret (`secret`, `pass`, `token`, `key`, `cle`…), à tout niveau.
- Journal d'accès : uvicorn écrit la ligne de requête de `/auth/callback` ; depuis le 2026-12-28 `socle.installer`
  pose sur le journal `uvicorn.access` un filtre (`ksocle/admin/journal.py`) qui remplace la valeur de `code`,
  `state`, `session_state`, `id_token`, `id_token_hint`, `access_token` et `refresh_token` par `***` (le reste de la ligne est
  intact ; le filtre survit à la reconfiguration des journaux par uvicorn). Un autre serveur ou reverse-proxy devant
  l'appli garde son propre journal : le régler de même.
- Limite : `private_key_jwt` (clé privée au lieu du secret) n'est pas proposé — chaque fournisseur le gère à sa façon
  (Entra exige un certificat X.509, Zitadel fournit lui-même la clé, Keycloak accepte un JWKS) ; le secret du client
  reste la méthode des clients confidentiels.

## Page Sécurité : CVE des paquets embarqués (2026-12-27)

Entrée **Sécurité** du menu Administration (après Mises à jour, adresse `#/security`, rôle opérateur pour lire et
lancer une vérification, administrateur pour les réglages et l'import) : les failles connues (CVE) des paquets que
l'appli embarque, et l'état de son durcissement.

### Inventaire
- **Paquets Debian du système** : `dpkg-query -W -f '${Package}\t${Version}\t${source:Package}\t${source:Version}\t${db:Status-Abbrev}'`,
  paquets « ii » seulement ; la comparaison se fait sur le **paquet source** et sa version (clé du tracker).
  `dpkg-query` refusé au service (`ExecPaths=`) sur une machine Debian : la page le dit (`securite.dpkg_illisible`).
- **Paquets Debian de l'image de l'appli** (appliance à deux images, socle et appli) : `/usr/lib/socle-immuable/couches/*.paquets`
  (nom, source, version, version du source) : la base dpkg en service est celle du socle seul ;
- **Dépendances Python** de l'interpréteur de l'appli (`importlib.metadata`), sauf celles installées par des paquets
  Debian (`/usr/lib/python3/dist-packages`, `python3-*`) : elles sont suivies par le tracker Debian (correctifs
  rétroportés à version égale) et donneraient de faux positifs côté PyPI.
- **SBOM CycloneDX JSON livré par l'appli** : `Appli.sbom` (variable `<APPLI>_SBOM`) ou `socle.securite.sbom` (chemin,
  ou fonction qui rend le document) ; purl `pkg:deb/debian/…` (qualificatif `upstream=<source>@<version>` de syft lu
  pour le paquet source, `distro=debian-13.x` pour la version de Debian), `pkg:pypi`, `pkg:cargo` (crates.io),
  `pkg:npm`, `pkg:golang`, `pkg:maven`, `pkg:gem`, `pkg:nuget`, `pkg:composer`. Les composants Python que syft trouve
  dans `/usr/lib/python3/dist-packages` sont écartés pour la même raison (sauf une copie figée `…/_v/`).
- Version de Debian : `/etc/os-release` (`VERSION_CODENAME`), à défaut le qualificatif `distro` du SBOM.

### Bases et comparaison
| Base | Adresse par défaut (réglable) | Ce qui part | Comparaison |
|---|---|---|---|
| Debian Security Tracker | `https://security-tracker.debian.org/tracker/data/json` (≈ 18 Mio en gzip, ≈ 105 Mio décompressé, décembre 2026) | rien : la base est téléchargée **en entier** (GET, `Accept-Encoding: gzip`) | locale : `releases.<nom de code>` de chaque CVE ; `resolved` + `fixed_version` > version source installée = « correctif publié », `resolved` + `fixed_version` `0` ou ≤ installée = non concerné, `open` / `undetermined` = « correctif pas encore publié » (avec `nodsa` / `nodsa_reason` affichés) ; versions comparées par l'algorithme de dpkg (`comparer_debian`, vérifié contre `dpkg --compare-versions` dans les tests) |
| OSV.dev | `https://api.osv.dev` | `POST /v1/querybatch` : pour chaque paquet non Debian, **écosystème, nom et version** seulement (lots de 500, pages `next_page_token` suivies) ; puis `GET /v1/vulns/<id>` pour le détail (gardé en cache par id + date de modification) | faite par OSV ; la version corrigée est la plus petite `fixed` au-dessus de la version installée (PEP 440 pour PyPI, semver sinon) |
| OSV.dev, scores des CVE Debian | même adresse | `POST /v1/querybatch`, écosystème `Debian:<n>` : **nom et version du paquet source** Debian seulement ; puis `GET /v1/vulns/DEBIAN-CVE-…` pour les seules CVE trouvées par le tracker | aucune : sert seulement au score CVSS (le tracker n'en porte pas) |

Rien n'est appelé tant qu'un administrateur n'a pas **donné son accord** (case désactivée par défaut, qui et quand
gardés, audit `security.consent`) ; l'interface le dit au même endroit. Adresses en **https seulement** (les bases ne
sont pas signées : TLS est leur seule protection), sans identifiants, paramètres ni fragment, jamais une adresse de
boucle locale, lien-local ou non spécifiée (vérifié à l'enregistrement et, après résolution DNS, à chaque contrôle).
User-Agent `ksocle` (ni le nom ni la version de l'appli ne partent). Réponses lues en flux et bornées (base Debian
64 Mio compressée / 640 Mio décompressée, un paquet du tracker 256 Mio, réponse OSV 32 Mio, fiche 4 Mio, 20 000
failles), délai de 120 s par lecture, 10 min pour toute la base Debian, aucune redirection suivie. La base Debian
téléchargée est écrite dans un fichier temporaire, comparée au `Content-Length` annoncé et **vérifiée** (gzip complet,
structure du tracker) avant de remplacer la précédente : une coupure garde la base d'avant. La base Debian est lue **en flux** (paquet par paquet) et seuls les paquets installés sont gardés :
≈ 190 Mio de mémoire et 4 s pour 1 000 paquets (mesuré le 2026-12-27), au lieu de ≈ 410 Mio pour un `json.load`.

**Sévérité** : OSV — libellé de la base (GHSA `CRITICAL` / `HIGH` / `MODERATE` / `LOW`), sinon score CVSS v3.x calculé
depuis le vecteur, à défaut CVSS v4.0 (`ksocle/cvss4.py`, portage du calculateur de référence FIRST / Red Hat,
identique sur 20 000 vecteurs) ; ≥ 9 critique, ≥ 7 haute, ≥ 4 moyenne, sinon basse. Debian — le JSON du tracker ne
porte pas de score CVSS : avec l'accord, le score vient de la fiche `DEBIAN-CVE-…` d'OSV (v3.x ou v4.0) ; sinon (hors
ligne, ou CVE sans score) l'`urgency` du tracker (`high` → haute, `medium` → moyenne, `low` / `unimportant` →
basse, `not yet assigned` → « non évaluée »). Hors ligne, la plupart des CVE Debian restent « non évaluées ».

**Statuts** : « correctif publié » (la version corrigée existe ; sur une appliance immuable elle arrive par une
mise à jour de l'appli : lien vers Mises à jour, version disponible citée si la page Mises à jour en voit une),
« correctif pas encore publié », « non concerné » (VEX). Même faille sous plusieurs identifiants (GHSA, PYSEC, CVE) :
un seul constat, le CVE en titre, les autres en alias.

### VEX (« non concerné », avec justification)
`Appli.vex` (`<APPLI>_VEX`, plusieurs chemins séparés par « : ») ou `socle.securite.vex`. Formats :
- **CycloneDX** (`bomFormat: CycloneDX`, `vulnerabilities[]`) : `id`, `analysis.state` (`not_affected`,
  `false_positive`, `resolved`, `resolved_with_pedigree` → non concerné ; `exploitable`, `in_triage` → affiché seulement),
  `analysis.justification` (`code_not_present`, `code_not_reachable`, `requires_configuration`,
  `requires_dependency`, `requires_environment`, `protected_by_compiler`, `protected_at_runtime`,
  `protected_at_perimeter`, `protected_by_mitigating_control`), `analysis.detail`, `affects[].ref` (bom-ref du même
  document ou du SBOM de l'appli, BOM-Link `urn:cdx:<série>/<version>#<bom-ref>`, ou purl) ;
- **OpenVEX** (`@context` openvex) : `statements[].vulnerability.name`, `products[].@id` (purl ; une image
  `pkg:oci/…` vaut par ses `subcomponents[].@id`), `status`
  (`not_affected`, `fixed` → non concerné ; `affected`, `under_investigation` → affiché), `justification`
  (`component_not_present`, `vulnerable_code_not_present`, `vulnerable_code_not_in_execute_path`,
  `vulnerable_code_cannot_be_controlled_by_adversary`, `inline_mitigations_already_exist`), `impact_statement`.
Le VEX vise un identifiant ou l'un de ses alias. Une justification hors de ces listes est ignorée (le détail reste).
Une déclaration dont **aucune cible** ne désigne un paquet (référence inconnue, produit sans purl), ou un
`not_affected` sans justification ni explication, est **écartée** et signalée (`securite.vex_cible`) : elle ne masque
jamais une CVE sur tous les paquets.

### Planification, alerte, hors ligne
- Contrôle au démarrage puis toutes les 24 h (`socle.securite.boucle()` dans le lifespan), bouton « Vérifier
  maintenant » (`POST /api/v1/security/check`, 202, contrôle en tâche de fond ; un seul à la fois, un contrôle manuel
  toutes les 5 minutes au plus, sinon 429 `securite.trop_tot`), relancé après chaque import (refusé en 409 pendant un
  contrôle).
- **Erreurs affichées** en tête de la page (jamais un « rien à signaler » muet) : base injoignable, réponse HTTP,
  fichier incomplet, téléchargement trop long, inventaire vide, version de Debian non détectée ou **absente de la
  base**, paquets d'un système non couvert (rpm, apk, deb d'une autre distribution), export OSV qui ne couvre pas un
  écosystème de l'inventaire, SBOM ou VEX illisible, déclarations VEX écartées. Un contrôle qui lève une exception
  inattendue garde le résultat précédent avec l'erreur `securite.echec` en tête et ouvre un problème d'alerte. Résultat dans `<données>/securite/resultat.json` (0600), bases dans `<données>/securite/` (0700).
- **« Aucune CVE » seulement si tout a été comparé** (0.5.4) : `resultat.couverture` = `{total, compares, complete}`, paquets
  de l'inventaire et paquets réellement comparés à une base. Rien ou une partie seulement comparée (aucune base chargée,
  base en erreur, écosystème sans export) : message orange, compteurs à « — » au lieu de 0. Accès autorisé ou base
  importée, mais des paquets non comparés : problème `securite.non_compares` de la page Alertes (sauf écosystème absent de
  l'export importé, seulement dit dans la page), levé au contrôle complet suivant. Une appli qui affiche elle-même
  `resume.a_traiter` doit lire `couverture.complete` avant d'écrire « 0 ».
- **Nouvelle CVE critique ou haute** (hors non concerné) : problème `securite.cve` de la page Alertes (niveau
  critique s'il y a une critique ; e-mail si les alertes e-mail sont actives, un seul par vague de nouveautés), audit
  `security.new_cve`, journal du serveur (avertissement) et trame syslog RFC 5424 si réglée (serveur, port UDP).
  Les identifiants viennent de bases externes : seuls ceux au format attendu sont gardés, et les caractères de
  contrôle sont retirés des textes, du journal et de la trame syslog.
- **Hors ligne** : sans l'accord, seules les bases importées servent. `POST /api/v1/security/import` (corps brut,
  768 Mio au plus, en-tête `X-Nom-Fichier`) accepte le JSON du tracker (brut ou gzip) et un export OSV : archive
  `https://osv-vulnerabilities.storage.googleapis.com/<écosystème>/all.zip` (par exemple `PyPI`, `crates.io`, `npm` ;
  rien n'est extrait sur le disque, 500 000 entrées et 512 Mio décompressés au plus) ou fichier JSON (une fiche, une
  liste, `{"vulns": […]}`, 64 Mio). Fiches normalisées à la lecture (types, tailles) : une fiche mal formée est
  ignorée, jamais une erreur du contrôle.
  De l'export OSV ne sont gardées que les fiches des paquets de l'inventaire (réimporter après une mise à jour de
  l'appli). `DELETE /api/v1/security/import/debian|osv` oublie une base.

### Durcissement (même page)
`socle.securite.durcissement = lambda: [{"id": "immuable", "etat": "ok", "detail_fr": "…", "detail_en": "…"}, …]` :
ids communs `immuable` (socle immuable vérifié), `verity` (dm-verity), `secureboot`, `tls`, `ports`, ou ids propres à
l'appli avec `titre_fr` / `titre_en` ; `etat` = `ok`, `attention`, `ko`, `non_fourni`. Ce que l'appli ne fournit pas,
le socle le lit s'il peut : Secure Boot (`/sys/firmware/efi/efivars/SecureBoot-*`), dm-verity (`roothash=` ou
`usrhash=` dans `/proc/cmdline` ; `systemd.verity=no|0|false|off` → inactif), TLS (requête reçue en https, directement ou par le proxy), ports TCP en
écoute et UDP liés (`/proc/net/tcp*`, `udp*` : dans un conteneur, ceux du conteneur ; `127.0.0.0/8`, `::1` et
`::ffff:127.x` comptés locaux). Le reste est affiché « non fourni ».

### Ligne « Socle » (onglet Durcissement, appliance immuable seulement)
Sur une appliance à images superposées (socle Debian < ksocle < appli), la page dit si le **socle installé est en
retard sur le dernier socle publié**. ksocle ne lance aucune commande et n'appelle aucun serveur pour cela : l'appli
fournit les données, lues de `socle etat` (version installée) et `socle maj-verifier` (dernière version publiée) du
système immuable.

```python
socle.securite.socle = {"version": "0.0.1", "publiee": "0.0.2", "verifie": 1798400000}
# ou une fonction relue à chaque affichage de la page (à garder rapide : lire un fichier d'état, pas le réseau)
socle.securite.socle = lambda: lire_etat_socle()      # -> dict du même format, ou None
```

| Clé | Type | Sens |
|---|---|---|
| `version` | texte, obligatoire | version installée du socle (`[0-9A-Za-z][0-9A-Za-z.+~_-]{0,39}`) ; absente ou illisible : ligne non affichée |
| `publiee` | texte ou `None` | dernière version publiée ; `None` (jamais vérifiée, dépôt injoignable) : état « inconnu » |
| `verifie` | nombre ou `None` | secondes epoch de la dernière vérification réussie ; `None` : « jamais vérifiée » |
| `datee` | nombre, facultatif | date signée de la publication lue (`publication.date` de `socle maj-verifier`), secondes epoch |
| `publiees` | liste de textes, facultatif | versions publiées connues : sert à compter les versions de retard |
| `retard` | entier > 0, facultatif | nombre de versions de retard déjà compté par l'appli (ignoré si `publiees` est fourni) |

`None`, attribut laissé à `None` (défaut), fonction qui rend `None` ou qui lève : **aucune ligne** (image Docker, où il
n'y a pas de socle). État calculé par `ksocle.admin.securite.etat_socle`, versions comparées en nombres
(`0.0.10` > `0.0.9`) : `a_jour` (`publiee` ≤ `version`), `en_retard` (`retard` = nombre de versions publiées après
l'installée, `None` si l'appli ne donne ni `publiees` ni `retard` : la page écrit alors « En retard » sans nombre),
`ancienne` (rien de plus récent, mais publication de plus de 90 jours ou datée du futur : miroir peut-être figé, la page écrit
« À vérifier »), `inconnu`. La ligne est la première de l'onglet Durcissement ; un socle en retard ou une
publication ancienne met le point de l'onglet sur « à
surveiller ». Elle ne crée ni alerte ni entrée d'audit.

`GET /api/v1/security` rend `"socle": null` ou
`{"version": "0.0.1", "publiee": "0.0.2", "verifie": 1798400000.0, "datee": null, "etat": "en_retard", "retard": 1}`.

### API
| Route | Rôle | Effet |
|---|---|---|
| `GET /api/v1/security` | opérateur | réglages, bases, dernier résultat (résumé, constats triés, erreurs traduites), durcissement, ligne « Socle » (`socle`, `null` sans socle) |
| `PUT /api/v1/security/settings` | administrateur | `actif` (accord), `debian_url`, `osv_url` (vide = défaut ; https, sans identifiants ni paramètres, pas d'adresse locale : sinon 422 `securite.url`), `syslog` ; audit `security.settings` |
| `POST /api/v1/security/check` | opérateur | contrôle en fond (202 ; 429 si un contrôle manuel date de moins de 5 min) ; audit `security.check` |
| `POST /api/v1/security/import` | administrateur | base importée (409 pendant un contrôle) ; audit `security.import` |
| `DELETE /api/v1/security/import/{debian\|osv}` | administrateur | base oubliée ; audit `security.forget` |
Export de configuration : section `security` (adresses et syslog ; l'accord ne s'exporte pas, il se redonne).

Sources (consultées le 2026-12-27) : Debian Security Tracker, JSON <https://security-tracker.debian.org/tracker/data/json>
(structure relevée sur le fichier : `status` `resolved` / `open` / `undetermined`, `urgency` `not yet assigned` /
`unimportant` / `low` / `medium` / `high` / `end-of-life`, `nodsa`, `nodsa_reason`, `repositories`) ; OSV
<https://google.github.io/osv.dev/post-v1-querybatch/>, <https://google.github.io/osv.dev/api/>, schéma
<https://ossf.github.io/osv-schema/>, exports <https://google.github.io/osv.dev/data/> ; CycloneDX 1.6
<https://cyclonedx.org/docs/1.6/json/> et `bom-1.6.schema.json` (énumérations `impactAnalysisState`,
`impactAnalysisJustification`) ; OpenVEX <https://github.com/openvex/spec/blob/main/OPENVEX-SPEC.md> ; purl
<https://github.com/package-url/purl-spec> ; CVSS v3.1 <https://www.first.org/cvss/v3.1/specification-document> ;
CVSS v4.0 <https://www.first.org/cvss/v4.0/specification-document> et calculateur de référence
<https://github.com/RedHatProductSecurity/cvss-v4-calculator> (`cvss40.js`, consulté le 2026-12-28) ; fiches
`DEBIAN-CVE-…` d'OSV, écosystème `Debian:13` (relevées le 2026-12-28) ; dpkg `lib/dpkg/version.c` (`verrevcmp`).
Non vérifié : nombre maximal de requêtes par lot OSV (non documenté ; lots de 500 retenus).

Revue sécurité (2026-12-28, trois angles : application et API, chaîne de construction et données externes, attaquant) :
constats corrigés avec un test de régression chacun (`tests/test_cve.py`, `tests/test_securite.py`).

### Limites
- Debian : pas de CVSS dans le tracker ; hors ligne, une CVE « non évaluée » peut être grave. Le score OSV d'une CVE
  Debian est celui de la CVE en amont (pas propre à la version Debian). Pas de prise en compte des rétroportages hors
  Debian.
- OSV hors ligne : comparaison locale `ECOSYSTEM` / `SEMVER` (plages `GIT` ignorées) ; ordre des versions Maven, NuGet…
  approché par la règle semver.
- Ports : liste de ce qui écoute vu de l'appli (conteneur ou machine), pas un balayage réseau.

## Coupure automatique sur CVE des modules de connexion (ksocle 0.5.0)

Page Sécurité, onglet « Coupure automatique » (`ksocle/admin/coupure.py`, moteur `ksocle/coupure.py`). **Désactivée
par défaut.** Quand une CVE haute ou critique couvre la **version exacte** d'un module qui sert à la connexion, un
e-mail part vers deux adresses, puis l'interface d'administration est coupée. Le service rendu par l'appli continue.
La remise en service se fait **uniquement depuis la console de la machine**.

### Réglages (`PUT /api/v1/security/cutoff`, administrateur)
- `actif` (faux par défaut), `emails` (exactement deux adresses différentes : deux administrateurs, pour les congés),
  `seuil` (`haute` = haute et critique, ou `critique`). Activer exige un serveur d'envoi réglé dans Alertes
  (`coupure.smtp`) ; mot de passe ou code TOTP redemandé pour un compte local.
- Activer vaut accord pour interroger OSV sur les **seuls** modules de connexion (écosystème, nom, version).
- Pendant une attente de confirmation, les réglages sont **figés** (409 `coupure.verrou`) : une session obtenue par la
  faille ne peut ni désactiver la fonction, ni changer les adresses, ni relever le seuil.
- Désactiver, ou remplacer une adresse, envoie un e-mail aux **anciennes** adresses ; le journal d'audit garde les
  adresses avant / après sous forme masquée (`a***@domaine`).
- Hors de l'export de configuration (comme l'accord des bases) ; jamais restauré par un `.kbak` (les deux fichiers
  d'état sont exclus de la sauvegarde et refusés à la restauration).

### Surveillance
- Modules : `PyJWT`, `httpx`, `h11`, `ldap3`, `qrcode`, plus `socle.coupure.modules_en_plus` (noms PyPI propres à
  l'appli). Version lue par `importlib.metadata` (celle qui tourne, pas celle d'un SBOM) ; un module absent est
  listé « absent ».
- Base : **toujours** `https://api.osv.dev` (`POST /v1/querybatch` puis `GET /v1/vulns/<id>`), certificat vérifié par
  les autorités du système (pas `SSL_CERT_FILE`), sans redirection, réponses bornées. L'adresse OSV réglable de la page
  Sécurité n'est **pas** utilisée ici : un miroir choisi par une session volée ou un import de configuration ne peut ni
  provoquer ni empêcher une coupure.
- Une fiche ne coupe que si : elle n'est pas retirée (`withdrawn`), elle porte un identifiant CVE, une plage
  `ECOSYSTEM` du paquet visé contient la version installée (comparaison PEP 440 faite par ksocle, tous les
  événements `introduced` / `fixed` / `last_affected` / `limit` en PEP 440 valide, sinon la plage est écartée ; la
  seule liste `versions` ne suffit pas), la gravité **de ce paquet** atteint le seuil (score CVSS de la fiche s'il se
  calcule, sinon libellé de la base ; jamais « inconnue ») et aucune déclaration VEX « non concerné » ne la vise (une
  déclaration sur une fiche vaut pour les autres fiches de la même CVE).
- Contrôle au démarrage, puis toutes les 6 h ; « Vérifier maintenant » une fois par 5 min. Une détection passe
  **en attente** ; la coupure n'a lieu qu'au contrôle fait au moins 30 min plus tard qui revoit la même CVE. Une
  attente n'est levée qu'après **deux** contrôles réussis consécutifs sans elle.
- Base injoignable : surveillance « impossible » affichée avec la date du dernier contrôle réussi, alerte au bout de
  24 h ; jamais de silence.

### Coupure
1. E-mail aux deux adresses par le serveur d'envoi des alertes : CVE, module, version, version corrigée (si c'est une
   version PEP 440 valide), ce qui est coupé (port refusé par le pare-feu, ou « réponses refusées par l'appli » sans
   règle réseau), comment rétablir. Aucun texte libre venu de la base, ni adresse IP, ni chemin.
2. Coupure, même si l'e-mail n'est pas parti (l'échec est noté et montré à la console) : `<données>/securite/
   coupure.json` passe à « coupée » ; `MiddlewareCoupure` (enveloppe ASGI la plus externe, posée autour de la pile
   construite par Starlette, donc devant tout middleware ajouté plus tard par l'appli) répond 503 à toute route sauf les
   canaux machine déclarés, avant toute identification ; page et JSON neutres (ni CVE, ni module, ni version).
3. Root (unités `<appli>-coupure.*`) voit le changement en quelques secondes, l'enregistre dans
   `<racine>/coupure-console.json` (hors de portée du service web), pose la table nftables `inet ksocle_coupure`
   (reset TCP sur les ports déclarés, sur le port vu après une redirection comme sur le port demandé avant elle ;
   boucle locale ouverte ; limité aux adresses déclarées) et arrête les unités déclarées.
4. Audit `security.cutoff`, problème d'alerte `securite.coupure`, syslog distant sans identifiant de CVE.

Le fichier d'état effacé, réécrit ou abîmé ne rouvre rien : le middleware garde en mémoire une coupure vue tant que
le fichier ne porte pas la remise en service faite par root, et root recoupe toute coupure qu'il a vue (une occurrence
neuve par fichier abîmé).

### Remise en service (console seulement)
- Console du socle immuable : bandeau « Interface d'administration coupée » et, à chaque connexion tant que c'est le
  cas, la question « Remettre l'interface d'administration en service ? (o/N) » (crochet `SOCLE_COUPURE`).
- Sans socle immuable : `<appli>-ctl coupure question` (console Debian, `docker exec` sur l'hôte).
- Refusé en SSH (variables `SSH_*` ou terminal pts hors conteneur ; « conteneur » se lit sur `/.dockerenv`,
  `/run/.containerenv` ou le cgroup de PID 1, jamais sur une variable d'environnement). Refusé aussi si la racine root
  est mal réglée (`coupure.racine`).
- Effet : CVE acquittées pour cette version du module, sous tous leurs identifiants (CVE, GHSA, PYSEC) ; une nouvelle
  CVE recoupera. Audit `security.cutoff_restored`, e-mail de remise en service aux deux adresses.

### API
| Route | Rôle | Effet |
|---|---|---|
| `GET /api/v1/security/cutoff` | opérateur | état ; réglages complets, CVE et modules pour l'administrateur seulement (opérateur : état, adresses masquées) |
| `PUT /api/v1/security/cutoff` | administrateur | `actif`, `emails`, `seuil` (+ `confirmation`) ; 409 `coupure.verrou` pendant une attente ; audits `security.cutoff_enable` / `_disable` / `_settings` / `_notice` |
| `POST /api/v1/security/cutoff/check` | opérateur | contrôle en fond (429 avant 5 min) ; audit `security.cutoff_check` |
| `POST /api/v1/security/cutoff/test-email` | administrateur | e-mail d'essai aux deux adresses (429 avant 1 min) |

Console : `<appli>-ctl coupure etat | appliquer | question | retablir --qui QUI` (root).

### Limites
- Conteneur, ou racine root non déclarée : coupure **applicative seulement** (affichée « par l'appli seulement ») ;
  un processus du conteneur qui écrit les fichiers d'état peut rouvrir. La séparation root n'existe que sur
  l'appliance (racine root 0700 hors des données, unités systemd).
- Sans port déclaré (canal machine sur le même port que l'interface), le parseur HTTP (`h11`) reste joignable : seule
  la couche applicative coupe. Les canaux machine gardés doivent avoir leur propre authentification, jamais le module
  surveillé.
- Une coupure effacée avant que root l'ait vue (quelques secondes) reste coupée pour le service web en cours, mais
  la console répond « en service » : relancer le service de l'appli depuis la console.
- Revenir à une image antérieure à ksocle 0.5.0 rouvre l'interface (elle ne connaît pas la coupure).

Revue sécurité (2026-12-28, trois experts : application et API, système, attaquant) : `docs/securite/
coupure-cve-0.5.0.md`, un test de non-régression par constat (`tests/test_coupure.py`, « revue de sécurité »).

Sources : OSV API <https://google.github.io/osv.dev/api/>, <https://google.github.io/osv.dev/post-v1-querybatch/> ;
schéma OSV <https://ossf.github.io/osv-schema/> (`affected[].ranges`, `ECOSYSTEM`, `events`, `withdrawn`) ; PEP 440
<https://peps.python.org/pep-0440/> ; nftables <https://wiki.nftables.org/wiki-nftables/index.php/Quick_reference-nftables_in_10_minutes>
(`ct original proto-dst`, `reject with tcp reset`, priorités des hooks) ; systemd.unit(5) (`PartOf=`,
`ReloadPropagatedFrom=`, `RequiresMountsFor=`) ; systemd.path(5).

## Assistant de configuration (bouton « Setup »)

Dans `index.html`, avant `socle/socle.js` : `<link rel="stylesheet" href="/static/socle/setup.css">` et
`<script src="/static/socle/setup.js"></script>` (obligatoire : la frise de l'assistant de premier démarrage en vient).
Après la connexion d'un administrateur, `chargerMaj()` pose le bouton **Setup** avant la zone du menu utilisateur
(`.tb-user-zone`) : halo doux et pastille « faites/total » tant que l'assistant n'est pas fini, caché ensuite.
L'écran `#/setup` (entrée « Assistant de configuration » du menu Administration) affiche chaque étape avec la page
qui la configure (écran du socle, ou de l'appli si elle le déclare dans `window.SOCLE.ecrans = { nom: { fn, role } }`).

Étapes par défaut : Accès et TOTP (`#/access`), Connexion OIDC (`#/access?onglet=oidc`, facultative, faite d'office
quand l'OIDC est actif ; seulement si l'appli propose `oidc`), Sauvegarde de l'appli (`#/appbackup`, faite d'office quand la
sauvegarde planifiée est active), Alertes e-mail (`#/alerts`, facultative, faite d'office quand elles sont actives),
Mises à jour (`#/updates`). L'appli les remplace :
```python
from ksocle.assistant import Assistant, Etape
socle.etapes_assistant([*Assistant.communes("acces", "sauvegarde", "maj",
                                            routes={"acces": "#/access", "sauvegarde": "#/appbackup", "maj": "#/updates"}),
                        Etape("sources", {"fr": "Sources syslog", "en": "Syslog sources"}, route="#/sources",
                              verifier=lambda: compter_sources() > 0)])
```
API (administrateur) : `GET /api/v1/setup/progress` → `{total, faits, courant, termine, etapes}` ;
`PUT /api/v1/setup/progress` `{"etape": id, "statut": "fait"|"ecarte"|null}` ou `{"aller": id}` (journal d'audit).

## Menu d'aide : réglage des adresses

Le logo et le nom de l'appli (barre du haut) ouvrent le menu d'aide : Site web, Prérequis, Documentation, Base de
connaissances, ouverts dans un nouvel onglet. Adresses par défaut : dépôt public de l'appli
(`https://github.com/komavil/<appli>`, tableau complet dans `docs/integration.md`, « Menu d'aide »), dans la langue
de l'interface. Réglage, au démarrage de l'appli :

| Besoin | Réglage |
|---|---|
| Autre site, mêmes chemins (miroir, documentation interne) | `<APPLI>_AIDE_BASE=https://docs.exemple.org` ou `Appli(..., aide_base=…)` |
| Masquer des entrées (ex. pas encore de base de connaissances) | `<APPLI>_AIDE_MASQUER=kb` (liste séparée par des virgules : `site`, `prerequis`, `documentation`, `kb`) ou `Appli(..., aide={"kb": None})` |
| Autre adresse pour une entrée | `Appli(..., aide={"documentation": "https://doc.exemple.org/{langue}/{appli}/"})`, ou une adresse par langue `{"fr": "https://…", "en": "https://…"}` |

Règles : https seulement (une adresse `http:`, `javascript:`, relative, avec identifiants, espace ou guillemet est
refusée), gabarits `{langue}` (`fr` / `en`) et `{appli}` seulement, entrées connues seulement ; un réglage refusé
arrête le démarrage avec un message clair (`ksocle.aide.ErreurAide`) plutôt qu'un lien cassé dans l'interface.
Les adresses retenues sont publiques (aucun secret) : `GET /api/v1/auth/methods` et `GET /api/v1/about`, clé `aide`
(`{"fr": {...}, "en": {...}}`, entrée masquée absente). Côté page, `window.SOCLE.aide` surcharge encore (mêmes formes,
`null` masque) et `window.SOCLE.aide = false` retire le menu.

## Nom de l'appli : toujours par configuration, jamais en dur

Le socle ne contient aucun nom d'appli (contrôlé par `site/tests/test_socle_neutre.py`, à reprendre tel quel) :

- **Serveur** : `Appli.nom` (premier argument de `Appli.depuis_env`) — préfixe des variables, cookies, jetons,
  en-tête CSRF `X-Requested-With`, User-Agent et image des mises à jour (`Maj(version, depot, nom)`, `nom`
  obligatoire).
- **Interface** : attribut `data-appli` de `<html>`, lu par `prefs.js` (clés `localStorage`) et par `i18n.js`, qui
  remplace chaque `{appli}` de ses textes au chargement. Les messages affichés par le noyau de l'appli avec `t()`
  sans paramètre (`api.injoignable`) portent donc le bon nom ; `ts()` reste valable. `window.SOCLE.appli` doit valoir
  la même chose que `data-appli`.
- Ne jamais surcharger un texte du socle dans l'appli pour corriger un nom : corriger le socle dans ksocle, puis
  figer la nouvelle version dans chaque appli (1.5.1 : `api.injoignable` disait « kyslog » partout ; kisk 1.5.0 le masquait par une
  surcharge dans `noyau.js`, retirée en 1.5.1).

## Mises à jour : appliance, Docker, Kubernetes (ksocle 0.5.0)

La page Mises à jour affiche le mode d'installation (`ksocle.conteneur.mode()` : appliance immuable, Docker,
Kubernetes) et ce qu'il permet :

- **appliance immuable** : mise à jour par image signée (page Système immuable) ;
- **Docker sans service** : « version X disponible » et `docker compose pull && docker compose up -d` (à lancer dans le
  dossier du `docker-compose.yml`) ;
- **Docker avec le service ksocle-maj** (profil `maj` du compose activé) : bouton **Mettre à jour vers X**
  (administrateur ; compte local : mot de passe redemandé), visible seulement quand la release annonce l'empreinte de
  son image ; la page suit l'opération, et si le nouveau conteneur ne démarre pas sain, le service remet l'ancien
  (« retour arrière ») ; carte « Service de mise à jour » : état, dernière opération et son journal ;
- **Kubernetes** : `helm upgrade <appli> <chart> --reuse-values --set image.tag=<version>` (ou Argo CD / Flux).

Vérification des releases (GitHub, GitLab, serveur HTTP) et annonce de l'image : aucune compression demandée,
réponse compressée refusée, octets reçus bornés (release 4 Mio, annonce 64 Kio), 30 s au plus par lecture
(`ksocle/admin/lecture.py`, KF-SYS-03 de la revue konfora 0.1.0). Même règle pour les réponses de l'autorité OAuth des
alertes e-mail (1 Mio).
Rien à brancher dans l'appli : `Maj` lit `<APPLI>_MAJ_SERVICE` / `<APPLI>_MAJ_JETON` (défauts du compose de
référence). API : `GET /api/v1/updates/service` (opérateur), `POST /api/v1/updates/apply` (audit `update.apply`).
Après une mise à jour par le bouton, reporter la nouvelle version dans le `.env` du compose (`<APPLI>_VERSION`) :
sinon un `docker compose up -d` ultérieur revient à l'ancienne image. Une mise à jour coupée (arrêt du service, de
l'hôte) est terminée ou annulée au redémarrage de ksocle-maj ; si elle ne peut pas l'être, le bouton est refusé et le
journal du service (`docker compose logs ksocle-maj`) dit pourquoi. Activer le
service, ce qu'il a le droit de faire et le proxy de socket : [integration.md](integration.md#mise-à-jour-en-docker--ksocle-maj).

## Mise en service d'une mise à jour sans vrai redémarrage (ksocle 0.5.6)

Appliance immuable à deux images, socle 0.0.2 au moins. Le moteur root choisit la voie la plus courte qui soit sûre : relance
des services, redémarrage du système seul, relance directe du noyau, redémarrage complet. ksocle montre et transmet ; il ne
décide de rien. Écrans : `web/socle/voies.js`. Routes : `ksocle.admin.voies.installer(app, socle, appeler, actif=…)`.

| Route (`/api/v1/immuable`) | Corps | Effet |
|---|---|---|
| `GET /voie` | | version en attente, progression, coupure mesurée, travaux en cours ou bloqués, réglages, historique |
| `POST /voie/decision` | `voie` facultative | voie qui serait prise, raison des voies écartées ; relit l'image, ne change rien |
| `POST /maj/activer` | `voie`, `premiere`, confirmation | met en service |
| `POST /redemarrage` | `forcer`, confirmation | redémarrage complet |
| `PUT /voie/reglages` | `voies`, confirmation | voies permises |

Contrôles du serveur, écran ou non :
- administrateur seulement ; jeton d'API refusé, lecture comprise ;
- confirmation = `machine` et `secret` (mot de passe de l'appliance), vérifiée par le moteur root. Cinq essais par compte en
  cinq minutes et par geste, puis 429 ; la voie est toujours nommée (400 sinon) ;
- relance directe du noyau jamais réussie sur ce matériel : `premiere: true` exigé (409 `voie.kexec_premiere`) ;
- travail en cours : le redémarrage complet demande `forcer: true` ;
- une seule relecture d'image à la fois (409 `voie.lecture_en_cours`) ;
- journal : `immuable.maj.activer`, `immuable.redemarrage`, `immuable.voies`, avec le résultat, jamais le mot de passe.

Les durées annoncées avant une mise en service sont des estimations ; dès qu'une mesure existe sur la machine, elle est
affichée. Le redémarrage complet ne laisse pas de suivi : `GET /voie` ajoute
`boot_id` et `demarre_ts`, et l'écran attend que le démarrage change. L'opération suivie est gardée dans l'onglet
(`sessionStorage`, sans secret) : l'écran rouvert pendant la coupure la retrouve. Réponse perdue à l'envoi : l'écran le
dit, laisse refaire la demande et abandonne le suivi si le même démarrage répond encore après 45 s.

## Appli qui a déjà son administration (ksocle 0.5.6)

Une appli en service avec ses propres comptes passe sur `ksocle.admin` sans geste de l'administrateur :

| Champ de `Appli` | Rôle |
|---|---|
| `reprise` | fonction qui lit l'ancien stockage et rend un dictionnaire neutre (`ksocle/admin/reprise.py`) : comptes et empreintes, double authentification, jetons, réglages, secrets, audit. Une seule fois, en une transaction, avant le contrôle des accès scellés ; l'ancien stockage n'est pas modifié (retour arrière A/B). `None` = installation neuve |
| `reprise_copie` | même dictionnaire, lu dans la copie scellée par la version d'avant : elle fait foi, un compte changé dans l'ancienne base est remis et signalé |
| `jetons_anciens` | préfixes de jetons encore acceptés : `{"kst": "entier"}` (empreinte du jeton entier) ou `{"ks": "id_secret"}` (`<préfixe>_<id>_<secret>`, seul le secret est haché) |
| `jeton_vu_pas` | secondes entre deux écritures de « dernière utilisation » (système sur clé USB : 3600) |
| `pages` | pages prises au socle ; une page absente n'a ni route ni entrée de menu, l'appli garde la sienne à la même adresse. `logs` (syslog distant, paquet de support) ne vient que si elle est demandée |
| `compte_unique` | profil léger : un seul compte, l'administrateur |
| `etapes_installation` | étapes propres de l'assistant de premier démarrage |
| `genres` | accès propres scellés avec ceux du socle |
| `confirmer_acces` | preuve d'identité (mot de passe, code TOTP, nouvelle connexion OIDC) redemandée aussi pour ce qui ouvre un accès : réglages OIDC et AD, compte créé ou promu, double authentification réinitialisée, jeton administrateur, phrase ou destination de la sauvegarde. Champ `reauth_password` ; l'interface commune la demande seule |
| `confiance`, `confiance_ad` | le moteur root confirme ses actions avec les comptes de l'appli : un administrateur créé ou changé doit être prouvé par le mot de passe d'un autre déjà approuvé (`docs/integration.md`) ; route `POST /api/v1/access/local/{compte}/approve` |
| `reglages_scelles` | réglages du socle scellés aussi (`("alertes", "syslog")`), quand l'appli les gardait dans sa configuration signée : changés machine éteinte, ils sont remis |

- Un ancien stockage illisible **empêche le démarrage** (`RepriseErreur`) : jamais une administration vide, dont
  l'assistant de premier démarrage serait ouvert à tous, à la place d'une ancienne abîmée.
- Réglages au format des anciennes applis (`enabled`, `issuer`, `servers`…) : `reprise.oidc`, `ad`, `alertes`, `syslog`.
  Un rôle inconnu donne « lecture ».
- Audit : entrées remises dans la chaîne du socle, puis une entrée `admin.reprise` (version d'avant, nombres, contrôle de
  l'ancienne chaîne).
- Routes de l'appli que ses jetons appelaient sous une adresse réservée aux personnes : `socle.jetons_permis`.
- Restauration d'une ancienne sauvegarde : `socle.garde.accepter_restauration(dossier, base, reprise=…, genres=…)`.
- Suite d'un changement de mot de passe (compte de la machine, partage…) : `socle.acces.ecouteurs_mdp`, `f(utilisateur,
  mot de passe, rôle)`.
- Journaux : `socle.journaux.demarrer()` dans le service ; `paquet_supplement` et `apres_reglage` pour l'appli.

Tests : `tests/test_reprise.py`, `tests/test_profil_admin.py`.

## Ce que l'appli garde

Son métier, ses réglages propres (page *Réglages*), ses problèmes d'alerte et le texte de son rapport, sa page Ports
(données `tools/docs/ports_data.py`). Tout le reste de l'administration vient du socle, à l'identique dans chaque
appli.
