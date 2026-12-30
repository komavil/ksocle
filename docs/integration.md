# Intégrer ksocle-immuable-app dans une appli (version figée, constructions hors ligne)


Appliance à deux images : le moteur root, la configuration signée et la page « Système immuable » sont communs,
voir [appliance.md](appliance.md).

## Méthode retenue : copie figée extraite du wheel, dans le paquet de l'appli

Chaque appli versionne, **dans son propre paquet Python**, la copie extraite du wheel de la version de ksocle
qu'elle utilise :

```
<appli>/<paquet>/_vendor/ksocle/                    # le paquet ksocle
<appli>/<paquet>/_vendor/ksocle-<v>.dist-info/      # METADATA, LICENSE, RECORD (sha256 et taille de chaque fichier)
<appli>/<paquet>/_vendor/KSOCLE                     # nom et sha256 du wheel d'origine (release GitHub / GitLab)
```

et place ce dossier en tête de `sys.path` au début de `<paquet>/__init__.py` :

```python
import os as _os, sys as _sys
_VENDOR = _os.path.join(_os.path.dirname(_os.path.abspath(__file__)), '_vendor')
if _VENDOR not in _sys.path:
    _sys.path.insert(0, _VENDOR)       # ksocle figé (docs/ksocle.md) : prioritaire sur toute copie installée
```

Pourquoi cette forme plutôt qu'un sous-module git ou un wheel à installer :

- elle marche **partout sans geste** : tests, lancement en développement, OVA / ISO (le paquet de l'appli est copié
  tel quel), **archive de mise à jour** (les installeurs déjà déployés n'acceptent que les dossiers connus de
  l'archive, dont le paquet de l'appli : une version qui intègre ksocle s'installe par l'ancien installeur), image
  de conteneur (le paquet est copié dans l'image) ; ni pip, ni réseau, ni étape de construction en plus ;
- `git archive` et les dépôts publics au code nettoyé contiennent tout (un sous-module y serait vide) ;
- l'empreinte de chaque fichier est contrôlable (`RECORD`) : `ksocle.integrite()` dans les tests de l'appli refuse
  une copie modifiée sur place ou complétée.

## Mettre à jour la version figée d'une appli

```
cd ksocle
python3 tools/construire-wheel.py                          # dist/ksocle-<v>-py3-none-any.whl (reproductible)
python3 tools/integrer.py ../<appli>/<paquet>/_vendor      # remplace la copie, contrôle le RECORD
python3 tools/integrer.py --verifier ../<appli>/<paquet>/_vendor
```

Puis tests de l'appli, CHANGELOG de l'appli (« ksocle <v> »), commit. Le wheel est reproductible : le sha256 noté
dans `_vendor/KSOCLE` est celui de l'asset de la release ksocle.

Test à ajouter dans chaque appli :

```python
def test_ksocle_fige():
    import ksocle
    assert ksocle.__file__.startswith(<chemin du paquet>/_vendor) and ksocle.integrite()['ok'] is True
```

## Fichiers d'interface

`ksocle.chemin_web()` donne le dossier `web/` de la copie figée (`ports-view.js`, `socle/`). L'appli sert ces
fichiers depuis ce dossier, ou les copie dans son dossier statique à la construction (`ksocle.copier_web()`).

**Coquille commune** (ksocle 0.5.6) : barre du haut, menu de gauche, routage par ancre, connexion, assistant, session
perdue et menu sur téléphone viennent aussi du socle ; l'appli n'écrit que ses écrans. `index.html` ne contient que les
balises de chargement, dans cet ordre :
```html
<html lang="fr" data-appli="exemple"> …
<script src="socle/prefs.js"></script>
<link rel="stylesheet" href="charte/charte.css"> socle/socle.css, aide.css, setup.css, coquille.css, puis app.css
<script src="socle/langue.js"></script>   <!-- I18N, t(), tn(), textes([[clé, français, anglais], …]) -->
<script src="socle/noyau.js"></script>    <!-- $, esc, api(), toast()… -->
<script src="i18n.js"></script>           <!-- textes de l'appli -->
socle/i18n.js, socle/aide.js, socle/setup.js, socle/socle.js, socle/coquille.js, puis app.js
```
`app.js` pose `window.SOCLE = { appli, accueil, marque, fonctions }` et appelle `coquille({ nom, logo, sousTitre, menu,
adminEnPlus, ecrans, entree, sortie })` (en-tête de `coquille.js`). Options : `SOCLE.etapesInstallation` (étapes propres de
l'assistant, avec `Appli.etapes_installation`), `SOCLE.restaurer` (restauration propre à l'appli dans l'assistant),
`SOCLE.audit` (`{ '<action>': (texte, champ) => texte }` : objet ou détail écrit par l'appli dans le journal d'audit, rendu dans
la langue de l'interface ; jamais pour une action dont l'objet est un nom saisi),
`compteurNav(route, n, ton)`, `ecranPortsSocle(page, ctx)`. Une appli qui a déjà son noyau et son routeur n'a rien à changer.
Essai au navigateur : `tests/test_coquille_page.py`.

Bouton **Setup** d'une appliance qui a sa propre interface (sans `socle/socle.js`) : charger `socle/setup.css` et
`socle/setup.js`, tenir la progression avec `ksocle.assistant` (`FichierEtat(<données>/assistant.json)`, étapes
`Assistant.communes(...)` + étapes propres, chacune avec la route de sa page), l'exposer par une route
administrateur `GET` / `PUT` (corps passé tel quel à `Assistant.appliquer`, `ErreurAssistant` → 400 / 404), puis :
```js
const b = KSetup.bouton(barreDuHaut, { avant: menuUtilisateur, ouvrir: () => { location.hash = '#/setup'; } });
b.maj(await lire());                                   // caché quand termine
KSetup.assistant(zone, { lire, poser, surEtat: b.maj, fermer, rendre: (etape, zone, { signal }) => afficherPage(etape.route, zone, signal) });
```
Entrée de menu (Paramètres) qui relance l'assistant : `KSetup.htmlEntreeMenu('#/setup')`. Exemple complet :
`web/charte/setup-exemple.html`. Une étape peut ouvrir un onglet précis de sa page : route `#/access?onglet=totp`
(paramètres simples `cle=valeur`, quatre au plus).

## Menu Infrastructure et page Accès & sécurité à onglets (ksocle 0.5.0)

À reprendre dans chaque appli qui sert `socle/socle.js` :
- **Menu** : `socleNavAdmin()` rend désormais le groupe **Infrastructure** (Ports) puis **Administration** ; rien à
  changer si l'appli pose son résultat tel quel (`#nav-admin`). Si l'appli a déjà sa section Infrastructure :
  `socleNavAdmin({ infra: false })` et `socleNavInfra({ titre: false })` sous son propre titre. Retirer toute entrée
  Ports que l'appli aurait ajoutée à la main sous Administration. L'adresse `#/ports` ne change pas.
- **Routeur** : il doit passer la requête de l'ancre à l'écran (`ctx.params = new URLSearchParams(<après le ?>)`) et
  ne prendre que la partie avant `?` comme nom de route (déjà le cas de kyslog et kisk) : `#/access?onglet=totp` ouvre
  l'onglet Double authentification. Le changement d'onglet réécrit l'ancre par `history.replaceState` (aucun
  `hashchange`, aucun nouveau rendu).
- **Fonctions proposées** : côté serveur `Appli(..., acces=("comptes", "totp", "jetons", "sessions"))` (défaut : les
  six ; `comptes` et `sessions` toujours ajoutées) ; côté page, facultatif, `window.SOCLE.acces = [...]` pour
  restreindre encore. Les fonctions absentes n'ont pas d'onglet et l'API les refuse (404 `acces.fonction_absente`).
- **Styles** : `socle/socle.css` à jour (onglets `.socle-onglet`, `.onglet-intro`, `.sr-only`).
- **Contrôle** : la page Accès & sécurité au navigateur, clair / sombre, FR / EN, flèches du clavier, rechargement sur
  un onglet, menu Infrastructure > Ports ; modèle : `tools/captures-acces.py`.

## Connexion OIDC standard et bouton OIDC de l'écran de connexion (ksocle 0.5.0)

Ce que chaque appli qui embarque `ksocle.admin` et sert `socle/socle.js` doit reprendre (kyslog, kisk, automation,
puis toute appli de profil « local ») :
- **Copie figée** ksocle 0.5.0 (`tools/integrer.py`) : `socle.js`, `i18n.js`, `socle.css` à jour (onglet « OIDC »,
  choix du fournisseur, bloc « À déclarer chez le fournisseur », bouton « Tester la connexion », écran de connexion
  avec le formulaire en haut, puis « ou », puis le bouton « Se connecter avec <fournisseur> » en dessous ; focus sur
  le champ identifiant). Rien à changer dans le
  routeur : l'écran de connexion lit `oidc_nom` dans `GET /api/v1/auth/methods`.
- **Réglage existant** : relu sans perte (fournisseur Keycloak, client confidentiel). Rien à migrer ; vérifier au
  banc que la connexion Keycloak d'avant marche encore et que le bouton dit « Se connecter avec Keycloak ».
- **Routes** : `/auth/oidc` et `/auth/callback` inchangées (même redirect URI à déclarer). Nouvelles routes servies par
  `socle.installer(app)` : `POST`/`GET /api/v1/access/oidc/trial`, `POST /api/v1/setup/access/trial` et
  `/api/v1/setup/access/trial/result` (déjà dans `PUBLIQUES_SOCLE`). Une appli qui filtre les chemins devant le socle
  (reverse-proxy, liste blanche) doit les laisser passer.
- **Textes surchargés** : une appli qui surchargeait `cnx.keycloak`, `ong.oidc` ou `source.oidc` dans son propre
  dictionnaire retire la surcharge (le nom vient du réglage).
- **Assistant de configuration** : étape « Connexion OIDC » ajoutée d'office aux étapes par défaut quand l'appli
  propose `oidc` ; une appli qui fixe ses étapes (`socle.etapes_assistant`) ajoute
  `Assistant.communes("oidc", routes={"oidc": "#/access?onglet=oidc"})` si elle le veut.
- **URL publique obligatoire** : activer l'OIDC exige désormais `url_publique` (la redirect URI n'est plus jamais
  déduite des en-têtes `Host` / `X-Forwarded-Host`). Un réglage existant sans URL publique continue de marcher, mais
  au build il faut la renseigner (Accès & sécurité > OIDC) et vérifier qu'elle est identique à la redirect URI
  déclarée chez le fournisseur.
- **Cookie de liaison** : `/auth/oidc` pose `<cookie>_oidc` (SameSite=Lax, `Path=/auth/`). Un reverse-proxy ou une
  appli qui réécrit les cookies doit le laisser passer sur `/auth/`.
- **Groupes** : hors Keycloak, un groupe `/parent/dl-x` ne correspond plus à `dl-x` ; régler les groupes tels que
  « Tester la connexion » les affiche.
- **CSP** : la fenêtre du test est une page servie par l'appli (aucun script) ; `connect-src 'self'` suffit.
- **Déconnexion OIDC** (ksocle 0.5.1) : `POST /api/v1/auth/logout` ajoute `id_token_hint` à l'URL de
  l'`end_session_endpoint` (plus de confirmation demandée par Keycloak). Rien à changer dans l'appli si elle utilise la
  route du socle ; une appli qui construit sa propre URL de déconnexion appelle
  `socle.acces.oidc_deconnexion(base, socle.acces.prendre_fin(request.cookies))`. `Identite` gagne un champ
  facultatif `session` (référence de l'id_token gardé côté serveur, jamais dans `dict()`). Vérifier au banc que
  `post_logout_redirect_uri` (`<url_publique>/`) est déclarée dans le client du fournisseur.
- **Gestes réservés à une personne** (ksocle 0.5.2, revue kuvago 0.1.0) : à l'intégration de 0.5.2, retirer de
  l'appli tout filtre maison qui refusait les jetons d'API sur les routes d'accès, de sauvegarde ou d'import de
  configuration du socle (le garde du socle le fait, `HUMAINS_SOCLE`) ; ajouter les gestes propres à l'appli par
  `socle.humains`. Une ré-authentification maison peut appeler `socle.acces.reauth(identite, valeur,
  request.cookies, ip)` (local, AD, OIDC, passerelle, jeton). Exclusion maison de `secrets/session.key` des
  sauvegardes : inutile (le socle l'exclut et la régénère à la restauration), sans danger si elle reste.
- **Passerelle SSO** (ksocle 0.5.2) : une appli derrière une passerelle (`<APPLI>_CLE_PASSERELLE`) voit ses gestes
  sensibles du socle refusés (403 `auth.reauth_passerelle`) tant que `<APPLI>_REAUTH_PASSERELLE=1` n'est pas réglé ;
  le dire dans la doc d'exploitation de l'appli avant la mise en production. Tests de l'appli qui jouent un geste
  sensible par la passerelle : `Appli(..., reauth_passerelle=True)` ou la variable d'environnement.
- **Contrôle au build** : écran de connexion avec et sans OIDC (formulaire, « ou », bouton OIDC dessous ; focus sur l'identifiant), onglet OIDC (choix du
  fournisseur, préremplissage), « Tester la connexion » contre un fournisseur OIDC du banc isolé (à installer s'il n'y en a pas : jamais celui de la prod), clair / sombre, FR / EN ;
  modèle : `tools/captures-oidc.py`.

## Page Sécurité : CVE des paquets embarqués (ksocle 0.5.0)

Ce que chaque appli qui embarque `ksocle.admin` doit fournir (guide complet : `docs/admin.md`, « Page Sécurité ») :
- **Copie figée** ksocle à jour (`socle.js`, `i18n.js`, `socle.css`, `ksocle/cve.py`, `ksocle/cvss4.py`,
  `ksocle/admin/securite.py`) :
  l'entrée Sécurité apparaît dans le menu Administration (`#/security`), rien à changer dans le routeur.
- **Lifespan** : lancer `socle.securite.boucle()` à côté de `socle.maj.boucle()` (contrôle au démarrage puis
  quotidien). Sans lui, seul « Vérifier maintenant » contrôle.
- **SBOM** : livrer dans l'image le SBOM CycloneDX JSON de la version (celui de la release, produit par syft :
  `syft dir:<racine> -o cyclonedx-json`) et le déclarer : `<APPLI>_SBOM=/usr/share/<appli>/sbom.cdx.json` (ou
  `Appli(..., sbom=…)`, ou `socle.securite.sbom = chemin | fonction`). Indispensable pour les crates Rust et les
  paquets npm (le socle ne voit seul que dpkg et Python). Une appliance immuable peut aussi couper l'inventaire en
  direct (`socle.securite.dpkg = False`) si le SBOM décrit déjà toute l'image.
- **VEX** : un fichier par version, `packaging/vex.openvex.json` (OpenVEX) ou `vex.cdx.json` (CycloneDX), livré dans
  l'image et déclaré par `<APPLI>_VEX` (plusieurs fichiers séparés par « : »). Chaque déclaration « non concerné »
  porte une justification de la liste (`code_not_reachable`, `vulnerable_code_not_in_execute_path`…) et un détail
  lisible : c'est lui qui s'affiche dans la page et dans le rapport de la chaîne de publication. Chaque déclaration
  **vise un paquet** : purl, bom-ref du SBOM livré ou BOM-Link `urn:cdx:<série>/<version>#<bom-ref>` (CycloneDX),
  purl ou `subcomponents` d'une image `pkg:oci` (OpenVEX). Une déclaration sans cible reconnue, ou un « not_affected »
  sans justification ni explication, est écartée et signalée (page : erreur `securite.vex_cible` ; outil : code 2).
- **Durcissement** : `socle.securite.durcissement = lambda: [...]` avec ce que l'appli sait prouver — appliance
  immuable : `immuable` (contrôle d'intégrité du socle), `verity` ; `tls` (certificat propre de l'appli) ; ports
  attendus (`ports` : `{"proto", "port", "portee"}`) ; ids propres avec `titre_fr` / `titre_en`. Ce qui n'est pas
  fourni et que le socle ne sait pas lire s'affiche « non fourni ».
- **Ligne « Socle »** (appliance immuable à images superposées seulement ; depuis 0.5.3) : l'appli passe au socle
  l'état lu de `socle etat` / `socle maj-verifier`, là où elle pose déjà `socle.securite.durcissement` :
  `socle.securite.socle = {"version": "0.0.1", "publiee": "0.0.2" | None, "verifie": <secondes epoch> | None}`, ou une
  fonction sans argument qui rend ce dictionnaire (relue à chaque affichage : lire un fichier d'état, pas le réseau) ;
  facultatifs : `datee` (`publication.date` de `socle maj-verifier` : sans elle, un miroir figé affiche « à jour ») ; `publiees` (liste des versions publiées) ou `retard` (entier) pour afficher « en retard de N
  versions ». Rien à poser dans l'image Docker : attribut laissé à `None` = ligne non affichée. Détail du contrat :
  `docs/admin.md`, « Ligne « Socle » ».
- **Réseau** : avec l'accord de l'administrateur, l'appli joint `security-tracker.debian.org` (443) et `api.osv.dev`
  (443), en https seulement (miroir compris, jamais une adresse locale) : à ajouter à la page Ports (flux sortants) et
  au pare-feu ; sinon mode hors ligne (import de fichier). Vers OSV ne partent que l'écosystème, le nom et la version
  des paquets (paquets source Debian compris, pour le score CVSS de leurs CVE) ; User-Agent `ksocle`.
- **Reverse-proxy** : laisser passer `POST /api/v1/security/import` jusqu'à 768 Mio (base Debian ≈ 105 Mio non
  compressée ; `client_max_body_size` / `maxRequestBodyBytes`).
- **Mémoire** : un contrôle lit la base Debian en flux (≈ 190 Mio de pointe pour 1 000 paquets) une fois par jour.
- **Journal d'accès** : rien à faire, `socle.installer` masque `code` / `state` dans `uvicorn.access`.
- **Contrôle au build** : page Sécurité clair / sombre, FR / EN, accord désactivé par défaut (aucun appel réseau
  tant qu'il n'est pas donné), « Vérifier maintenant » avec l'accord sur le banc (accès Internet du banc, sinon import
  des deux fichiers), un VEX « non concerné » affiché avec sa justification, alerte d'une CVE haute (VEX retiré pour
  l'essai), section Durcissement ; modèle : `tools/captures-securite.py`.

### Chaîne de publication : scan CVE du SBOM
`tools/scan-cve-sbom.py <sbom.cdx.json> --vex <vex> --json <appli>-<v>-cve.json --markdown <appli>-<v>-cve.md
[--seuil haute]` : paquets Debian contre le tracker (téléchargé, ou `--debian-base`), autres contre OSV (ou
`--osv-export all.zip`), VEX appliqué, scores CVSS des CVE Debian par OSV en ligne.
- Code **1** (bloquant) : un constat atteint le seuil (défaut : haute) hors « non concerné » (VEX), ou une faille **non
  évaluée dont le correctif est publié** (une image construite doit embarquer les correctifs publiés ;
  `--inconnue ignore` pour l'inverse). Les failles sans correctif publié bloquent aussi au seuil, sauf
  `--sans-correctif ignore` (elles restent alors dans le rapport) : à décider par appli, la règle par défaut étant de
  les justifier par un VEX.
- **Exception** : une faille Debian au seuil, sans correctif, classée `nodsa` (mineure) ou « sans importance »
  (`unimportant`) pour la version de l'image ne bloque pas ; elle reste listée et est comptée à part
  (`non_bloquants_debian`, et `classement_debian` sur le constat). Non classée, `undetermined`, en fin de support, donnée
  absente ou illisible, correctif publié mais non repris : bloquante. La page Sécurité ne change pas.
- Code **2** (erreur, jamais un « OK » par défaut) : base injoignable sans base locale, SBOM ou VEX illisible, SBOM
  sans paquet, paquets d'un système non couvert (rpm, apk, deb non Debian), déclaration VEX sans cible du SBOM ou sans
  justification, Debian non détectée ou absente de la base, export OSV qui ne couvre pas un écosystème du SBOM,
  adresse de base non https.
- Rapports JSON et Markdown (cellules neutralisées) joints à la release (`.local/github-release.sh`). Règle du
  processus : `docs/cycle-appli/README.md`, phase 7.

## Coupure automatique sur CVE des modules de connexion (ksocle 0.5.0)

Guide de la fonction : `docs/admin.md`, « Coupure automatique ». Revue : `docs/securite/coupure-cve-0.5.0.md`.
Ce que chaque appli qui embarque `ksocle.admin` branche :

- **Copie figée** ksocle à jour (`ksocle/coupure.py`, `ksocle/admin/coupure.py`, `ksocle/systeme/coupure*.in`,
  `web/socle/coupure.html`, `socle.js`, `i18n.js`, `socle.css`) : l'onglet apparaît dans la page Sécurité.
- **Lifespan** : `asyncio.create_task(socle.coupure.boucle())` à côté de `socle.securite.boucle()`.
- **Modules propres** : `socle.coupure.modules_en_plus = ["…"]` (noms PyPI) pour tout module de connexion propre à
  l'appli (client SAML, RADIUS…).
- **Middleware** : rien à faire ; `socle.installer(app)` enveloppe toute la pile (y compris les middlewares ajoutés
  ensuite). Ne pas servir l'appli ASGI autrement que par `app` (pas de sous-application montée devant).
- **Canaux machine** (`Appli(coupure_garder=("/api/v1/ha/",))` ou `<APPLI>_COUPURE_GARDER`) : préfixes minimaux, à
  authentification propre (mTLS, jeton statique), jamais par le module surveillé (PyJWT). Refusés au démarrage :
  `/`, `/api/`, `/api/v1/`, `/auth…`, et tout préfixe qui couvre connexion, accès, sécurité, configuration, assistant,
  sauvegardes, mises à jour ou À propos (`coupure.garder`). Mieux : un port à part, non déclaré dans les ports coupés.
- **Appliance (séparation root)** :
  1. dossier root 0700 sur le disque de données, hors des données de l'appli et hors des `ReadWritePaths` du service
     (ex. `/var/lib/<appli>/coupure`), listé dans `SOCLE_PERSISTE` ;
  2. fichier root `/etc/<appli>/coupure.env` dans l'image (lu par les unités, jamais l'environnement du service) :
     `<APPLI>_DONNEES`, `<APPLI>_COUPURE_RACINE`, `<APPLI>_COUPURE_PORTS` (ports où uvicorn **écoute**, après une
     redirection : 8443 derrière un 443 → 8443 ; le port d'origine est coupé aussi par `ct original proto-dst`),
     `<APPLI>_COUPURE_ADRESSES` si l'appli sert le même port sur d'autres adresses (BMC simulées…), et
     `<APPLI>_COUPURE_UNITES` seulement si l'interface tourne dans sa propre unité ;
  3. unités générées dans l'image et activées :
     `ksocle.coupure.unites_systemd("<appli>", "/usr/sbin/<appli>-ctl", "<données>/securite/coupure.json",
     "<racine>", env="/etc/<appli>/coupure.env", service="<appli>.service")` → `<appli>-coupure.service` (avant
     l'interface, relancé et rechargé avec `nftables.service`), `-coupure.path`, `-coupure.timer`,
     `-coupure-maj.service` ; côté service de l'appli : `Wants=` / `After=<appli>-coupure.service` ;
  4. `<appli>-ctl coupure …` relié à `ksocle.admin.ctl.coupure(appli, argv)` ;
  5. socle immuable : `SOCLE_COUPURE="/usr/sbin/<appli>-ctl coupure"` dans `app.conf` (bandeau et question à la
     connexion console) ;
  6. code lancé par root (ctl, `site-packages`) non inscriptible par l'utilisateur du service (acquis en OS immuable,
     à vérifier pour un paquet classique).
- **Conteneur** : coupure applicative seulement (pas de nftables, pas de séparation root) ; rétablissement par
  `docker exec <conteneur> <appli>-ctl coupure question` depuis l'hôte. Le dire dans le manuel de l'appli.
- **Page Ports** : flux sortant `api.osv.dev` 443 (déjà déclaré pour la page Sécurité).
- **Contrôle au build** : onglet Coupure clair / sombre, FR / EN, désactivé par défaut ; activation avec deux
  adresses et e-mail d'essai vers le SMTP du banc ; coupure simulée (fiche OSV d'essai servie par un faux OSV local :
  `tests/test_coupure.py`) puis, sur le banc, 503 sur l'interface, reset TCP sur le port, canaux machine joignables,
  question à la console tty1, refus en SSH, e-mail de remise en service ; `systemctl reload nftables` pendant la
  coupure : règle remise.

## Menu d'aide (ksocle 0.5.0)

Le logo et le nom de l'appli, en haut à gauche de la barre du haut, suivis d'un chevron, ouvrent un menu d'aide :
**Site web de <appli>**, **Prérequis**, **Documentation**, **Base de connaissances** (EN : *<app> website*,
*Requirements*, *Documentation*, *Knowledge base*), chacune avec son icône et l'indication « ouvre un nouvel onglet »
(icône + texte lu par les lecteurs d'écran), liens `target="_blank" rel="noopener noreferrer"`. Ouverture au survol
(délai d'intention 120 ms, fermeture 350 ms après la sortie de la zone), au clic, au toucher (pas de survol sur
écran tactile) et au clavier ; clic ou toucher en dehors : fermeture. FR / EN selon la langue de l'interface ; le
bouton garde les couleurs de la barre noire, le menu déroulant suit le thème clair / sombre comme le menu utilisateur.

**Changement de la barre du haut** : le lien `<a class="brand">` (logo + nom, retour à l'accueil) est remplacé par
un bouton `button.brand.ks-aide-btn` au même visuel (même contenu, mêmes classes, logo à la même place) suivi du
chevron, dans un conteneur `.ks-aide`. Le logo ne ramène donc plus à l'accueil : l'accueil reste la première entrée
du menu de gauche. Un sélecteur d'appli qui visait `.topbar a.brand` vise désormais `.topbar .brand`. Si toutes les
entrées sont masquées, le lien d'origine est rétabli tel quel.

### Adresses par défaut

| Entrée | Sans réglage : dépôt public de l'appli (`https://github.com/komavil/<appli>`) | Avec une base réglée |
|---|---|---|
| Site web | page du dépôt | `<base>/fr/<appli>/`, `<base>/en/<appli>/` |
| Prérequis | `README.fr.md#installation`, `README.md#installation` | `<base>/fr/<appli>/prerequis/`, `<base>/en/<appli>/requirements/` |
| Documentation | `README.fr.md`, `README.md` | `<base>/fr/manuels/<appli>/`, `<base>/en/manuals/<appli>/` |
| Base de connaissances | `/issues` | `<base>/fr/<appli>/kb/`, `<base>/en/<appli>/kb/` |

`<appli>` = nom court de l'appli (`Appli.nom`, `data-appli`, `SOCLE.appli` : minuscules, chiffres, tirets).

### Ce que l'appli fournit

- **Serveur, profil local** (`ksocle.admin`) : rien d'obligatoire. Réglages facultatifs :
  - `Appli(..., aide_base="https://docs.exemple.org")` ou `<APPLI>_AIDE_BASE` : autre site, mêmes chemins ;
  - `Appli(..., aide={"site": "https://www.exemple.org/{langue}/{appli}/", "documentation": {"fr": "https://…/fr/",
    "en": "https://…/en/"}, "kb": None})` : surcharge par entrée (adresse, gabarit `{langue}` / `{appli}`, une
    adresse par langue, `None` pour masquer) ;
  - `<APPLI>_AIDE_MASQUER=kb,prerequis` : entrées masquées.
  Adresses validées au démarrage (`ksocle.aide.ErreurAide` : https seulement, nom d'hôte, ni identifiants ni espace,
  gabarits `{langue}` et `{appli}` seulement, entrée connue) et exposées dans `socle.aide`, sous la clé publique
  `aide` de `GET /api/v1/auth/methods` et de `GET /api/v1/about` : `{"fr": {"site": …, "prerequis": …,
  "documentation": …, "kb": …}, "en": {…}}` (une entrée masquée est absente).
- **Serveur, profil client** (ou toute appli sans `ksocle.admin`) : `ksocle.aide.liens_aide_langues(nom, base,
  surcharges)` donne la même forme, à servir à la page si l'appli veut d'autres adresses que les défauts.
- **Page avec `socle/socle.js`** : charger `socle/aide.css` (après `charte/charte.css`) et `socle/aide.js` **avant**
  `socle/socle.js`. Le branchement est automatique au chargement : menu monté sur `.topbar .brand`, adresses lues
  dans `/api/v1/auth/methods` (langue de l'interface, `LANGUE`), adresses par défaut si la clé est absente ou la
  requête en échec. Surcharge côté page : `window.SOCLE.aide = { kb: null, site: 'https://…/{langue}/' }` (mêmes
  formes que côté serveur ; une adresse non https est ignorée), `window.SOCLE.aide = false` : pas de menu. Une appli
  qui redessine sa barre du haut rappelle `socleAide(reponseDeMethods)`.
- **Page sans `socle/socle.js`** (appliance à interface propre) : charger `socle/aide.css` et `socle/aide.js`, puis
  soit le montage déclaratif `<a class="brand" href="…" data-ks-aide="<appli>">` (et `data-ks-aide-base="https://…"`
  au besoin), monté seul au chargement, soit :
  ```js
  const m = KAide.monter(document.querySelector('.topbar .brand'), { appli: '<appli>', langue: 'fr', liens });
  m.maj(reponse.aide);    // forme du serveur { fr, en } ou forme plate { site, prerequis, documentation, kb }
  m.detruire();           // lien d'origine rétabli
  ```
  `liens` complète les adresses par défaut (`null` masque une entrée) ; option `defauts: false` pour ne garder que
  les entrées données (forme du serveur). Exemples : `web/charte/setup-exemple.html`, `web/charte/exemple.html`.
- **CSP** : aucun script ni style en ligne ajouté, aucun appel réseau autre que `GET /api/v1/auth/methods` (même
  origine) ; `script-src 'self'` et `connect-src 'self'` suffisent. Les adresses du menu sont des liens de
  navigation (aucune règle `connect-src` / `frame-src`).
- **Écran de connexion et assistant de premier démarrage** : pas de menu (pas de barre du haut, marque seule).

### Accessibilité (choix du motif)

Motif ARIA « bouton de menu » à liens (WAI-ARIA APG, *Navigation Menu Button*) : bouton `aria-haspopup="menu"`,
`aria-expanded`, `aria-controls` ; liste `ul[role=menu]` étiquetée, `li[role=none]`, liens `a[role=menuitem]` à
tabindex roulant. Retenu plutôt qu'un simple dévoilement de liens parce que le menu se pilote aux flèches (haut / bas,
Début / Fin, première lettre) comme le menu utilisateur, que Échap referme et rend le focus au bouton et que Tab sort
du menu en le refermant : c'est le contrat clavier du motif menu. Entrée suit le lien, Espace aussi. Le nom du bouton
garde le texte visible (nom de l'appli) suivi de « Aide et ressources » (texte masqué). Texte ≥ 12 px, contraste AA
dans les deux thèmes, focus visible, animation d'ouverture et rotation du chevron coupées par
`prefers-reduced-motion`, cibles plus hautes au toucher (`pointer: coarse`).

### Applis clientes (Rust) et toute autre interface

Mêmes entrées dans le même ordre, mêmes adresses par défaut (tableau ci-dessus), mêmes libellés FR / EN, même
déclencheur (logo + nom + chevron, en haut à gauche), même comportement (survol avec délais, clic, toucher, clavier,
nouvel onglet ou navigateur par défaut du système pour une appli de bureau, aucune donnée envoyée). Adresses
surchargeables par la configuration de l'appli, refusées si elles ne sont pas en https. Le module `ksocle.aide`
(`CHEMINS`, `BASE_DEFAUT`) et `web/socle/aide.js` (`KAide.CHEMINS`, `KAide.TXT`) font foi.

### Contrôle au build

Menu ouvert au survol, au clic, au clavier (flèches, Échap qui rend le focus) et au toucher, clair / sombre, FR / EN,
1024 px et 390 px ; chaque entrée ouvre la bonne page du site produit dans un nouvel onglet (pages publiées par le
site : sinon 404) ; surcharges de l'appli prises en compte. Modèle : `tools/captures-aide.py`.

## Cache navigateur des fichiers d'interface

Toute appli web pose, au démarrage, `installer_cache(app)` (`ksocle.cache`) : `Cache-Control: no-cache` sur
`/static/*` et sur la page d'entrée `/`. Sans cet en-tête, `StaticFiles` n'envoie que `ETag` / `Last-Modified` et le
navigateur peut garder un ancien script après une mise à jour (cache heuristique). Avec `no-cache`, il revalide à
chaque chargement et reçoit un 304 sans corps tant que le fichier n'a pas changé. Préfixes et pages réglables
(`installer_cache(app, prefixes=('/static/', '/plugin/ui/'), pages=('/', '/index.html'))`) ; un `Cache-Control`
déjà posé par une route est conservé.

## Accès scellés d'une appliance (ksocle 0.5.5, socle 0.0.2)

Appli dont l'administrateur est un compte de sa base, sur le disque de données : qui écrit ce disque machine éteinte
choisissait le mot de passe (T-13). `ksocle.sceau` garde une copie complète des accès dans le sceau `acces` du socle, sur
le disque système ; cette copie fait foi.

1. **Déclarer** `SOCLE_SCEAUX="acces"` dans `app.conf` : sans cette ligne, le socle considère que l'image ne sait pas
   sceller et retire la copie au démarrage (retour arrière vers une version d'avant). Socle 0.0.2 exigé à la construction.
2. **Décrire les accès** : `MagasinSQLite(transaction, {genre: Table(table, clé, champs, creation)}, {genre: (lire,
   remettre)})`, ou un objet à soi (`genres`, `lire`, `remettre`). Champs = ce qui donne l'accès (empreinte, rôle, actif,
   échéance), jamais les dates de connexion. `retenir` pour une table partagée avec d'autres réglages. Changer les champs
   d'un genre = changer son nom.
3. **Choisir le dépôt** : `DepotSocle(module du socle)` en root ; `DepotMoteur(appeler)` depuis un service sans droit, le
   moteur root servant `acces_lire` / `acces_sceller` par `operation_root`. `None` hors appliance : garde inactive.
4. **Au démarrage**, avant tout autre usage : `fichiers_ordinaires(base)`, `assainir(connexion, tables)` avant la création
   du schéma, puis `Garde(...).demarrer()`. En échec, les connexions restent refusées (503) et l'essai est repris.
5. **Écritures** : `garde.marquer()` APRÈS chaque écriture d'un accès ; `Intercepteur` le plus à l'extérieur de l'appli
   scelle avant la réponse, ou annule le changement et répond 503. Hors requête : `garde.valider()`.
6. **Connexions** : `garde.conforme(genre, clé)` après le mot de passe, à l'usage d'un jeton, avant une connexion
   d'entreprise et à la ré-authentification. Clé des sessions : `cle_volatile('/run/<appli>/session.key')`.
7. **Premier démarrage** : rejoué seulement si la copie ne contient aucun compte ; un marqueur « déjà fait » du disque de
   données ne suffit pas. Code d'enrôlement renouvelé à chaque démarrage tant qu'aucun compte n'existe.
8. **Restauration d'un `.kbak`** : `garde.adopter()` à la fin, sur l'ordre de l'administrateur. **`reset-admin`** à la
   console : `DepotSocle(socle, secours=True)`, `demarrer(patience=PATIENCE_S)` (le service scelle peut-être un changement), suppression, `valider(abandonner=False)` ; contrôle
   impossible = `garde.vider()`.

9. **Ce qui donne un rôle ou une confiance sans compte** se scelle aussi : serveur qui répond des droits (vCenter d'un
   plugin), adresse d'une page de connexion, jeton d'un agent, clé et membres d'un cluster, mot de passe d'une BMC.
   Exemples : kastel `scelles.py` (genres `vcenters`, `agents`, `enrolements`), kbmc (`bmc`), kstore `agent/hascelle.py`.
   Fichiers remplacés d'un coup : sceau à part (`DepotSocle(nom='cluster')`, à déclarer dans `SOCLE_SCEAUX`), textes par
   `Garde(messages=…)`, `garde.annoncer(genre, clé, valeur)` juste avant chaque écriture.

**Appli bâtie sur `ksocle.admin`** : tout est fait par `ksocle/admin/scelles.py` (comptes, double authentification, jetons,
OIDC / AD, enrôlement, restauration .kbak). Il reste à l'appli :

1. `SOCLE_SCEAUX="acces"` dans `app.conf` ;
2. dans l'unité du service seulement (ni conteneur ni `<appli>-ctl`) : `<APPLI>_SCEAU_SOCK=/run/<appli>-socle/socle.sock` et
   `<APPLI>_CLE_SESSION=/run/<appli>/session.key` ;
3. `assainir_au_demarrage("<appli>", <base du socle>)` juste après `restauration_au_demarrage`, avant toute ouverture de la
   base (sinon `Socle()` refuse de démarrer) ; l'appli crée ses déclencheurs et ses vues après ;
4. moteur root : actions `sceau.ACTIONS_MOTEUR` servies par `sceau.operation_moteur(module du socle, alerter, action, **a)`,
   lignes acceptées jusqu'à `sceau.LIGNE_MAX`, titres `sceau.TITRES` ;
5. après `reset-admin` et `enroll-code --new` à la console : `<appli>-ctl acces-lire` sous le compte du service, puis en root
   `sceau.geste_console(socle, copie, reinitialise)`, qui ne reprend de la base que ce que le geste change.
6. appli qui avait déjà ses propres accès scellés (ksocle 0.5.6) : `Appli.reprise_copie`, voir « Appli qui a déjà son
   administration » (`docs/admin.md`) ; accès propres scellés avec les autres : `Appli.genres = {nom: (lire, remettre)}`,
   puis `socle.garde.marquer()` après chaque écriture et `socle.garde.conforme(genre, clé, valeur)` à l'usage.

Attaques et cas de non-blocage : `tests/test_sceau_admin.py`.

### Actions root confirmées par un compte de l'appli (ksocle 0.5.6)

Appli à moteur root séparé qui fait confirmer ses actions du système (changer d'image, accès système, réinstallation) par ses
comptes, sans mot de passe de l'appliance à part : un service compromis peut faire sceller un administrateur de son choix.
`ksocle.confiance` l'empêche de s'en servir : root tient la liste des administrateurs approuvés dans un sceau à part
(« confiance », rien à déclarer dans `SOCLE_SCEAUX`), que le service ne peut pas écrire et qu'une version d'avant laisse en place.
Sans objet pour une appli dont le service tourne en root.

1. `Appli(confiance=True, confirmer_acces=True)` ; `confiance_ad=True` si le moteur root accepte aussi une session AD ;
2. moteur root : `sceau.operation_moteur(…, confiance=True, convertir=<copie d'une version d'avant>, autre=<vérifie une preuve AD>)` ;
3. vérificateur du socle : `confiance.verifier(module du socle, compte, mot de passe)` rend le compte ou `None`
   (partition de configuration absente comprise : la console reste ouverte). **Mot de passe seulement** : le service lit
   la clé TOTP, un code ne prouve rien à root (il peut être demandé en plus). Session OIDC : attestée par le service seul, demander
   un compte local approuvé ;
4. service : `socle.acces.exiger_approuve(compte)` avant l'appel, pour un refus clair ; comptes écrits hors des routes de ksocle
   (import de configuration, copie d'un autre nœud) : `with socle.garde.prouver("comptes <nom>", preuve):` autour de
   l'écriture, `preuve` = ce que rend `socle.acces.reauth(…, mdp_exige=True)` ; restauration : `garde.accepter_restauration(…,
   preuve=)` ou `garde.adopter(preuve)` ;
5. console : `<appli>-ctl approuver [compte]` en root, `ksocle.admin.ctl.approuver(module du socle, compte, alerter)` : le mot de
   passe de ce compte est demandé ; sans compte, la
   liste gardée par root ; `--ad` montre le réglage Active Directory en entier (refusé s'il est trop long pour l'être)
   puis demande « oui ». `alerter=` ici et dans `sceau.geste_console` : l'alerte « à approuver » suit le geste ; montrer la liste lève celle
   des accès approuvés (`acces-approuves`), que le service ne peut pas lever.

| Changement | Approuvé si |
|---|---|
| premier administrateur (machine neuve, ou après `reset-admin`) | toujours |
| administrateur créé ou promu, mot de passe changé, restauration | mot de passe d'un administrateur déjà approuvé |
| créé depuis une session AD ou OIDC, import sans preuve | plus tard : bouton « Approuver » ou console |
| mise à niveau | administrateurs de la copie en place ; s'ils sont plusieurs, une alerte les nomme une fois |
| mot de passe changé pendant un retour à une version d'avant | à la console |

Une alerte nomme aussi chaque accès approuvé par le mot de passe d'un autre administrateur. Tant qu'aucun administrateur n'est approuvé, l'accès
système ne s'ouvre pas depuis l'interface : sur une appliance, passer par le menu de la console (mot de passe root). Un administrateur non approuvé ouvre
l'interface, une alerte le nomme, et le dernier approuvé ne peut pas être supprimé.

**Reste ouvert, service compromis pendant qu'il tourne** : le mot de passe d'un administrateur saisi à ce moment passe par lui et
peut servir à une action ou à une approbation de son choix ; il voit aussi le code d'enrôlement, donc peut prendre la place du premier
administrateur ; un mot de passe faible se cherche hors ligne dans l'empreinte qu'il lit ; compromis avant la première version qui
tient cette liste, son compte est approuvé avec les autres (l'alerte le nomme) ; il peut faire perdre
l'approbation à tous, et épuiser les dix essais (confirmations refusées cinq minutes, autant de fois qu'il veut ; la console n'est
pas freinée). S'il passe avant le premier administrateur, aucune alerte ne porte son nom : c'est l'administrateur légitime qui est
annoncé « à approuver ». **Si votre propre compte est annoncé « à approuver » juste après l'enrôlement, ne pas l'approuver : refaire
`reset-admin` et regarder la liste à la console.** Partition de configuration qui ne s'écrit plus : `reset-admin` vaut jusqu'à
l'arrêt, puis l'ancienne liste revient. Dans chaque cas, `<appli>-ctl approuver` à la console montre la vraie liste ;
après un incident, `reset-admin` (changer un mot de passe ne retire pas un compte approuvé en trop). Une machine administrée
seulement par OIDC n'a aucun compte pour confirmer une action root : en créer un, puis l'approuver à la console.
Attaques et gestes légitimes : `tests/test_confiance.py`.

Alertes : `acces-modifies`, `acces-refuse` (rouge), `acces-adoptes`, `acces-sans-copie` (orange). Ce que la copie ne couvre
pas : une écriture du disque système, la lecture du disque de données, une machine jamais enrôlée, un service en ligne
compromis (sauf ses actions root : `ksocle.confiance`, ci-dessus). Attaques et cas de non-blocage à rejouer dans chaque appli : `tests/test_sceau.py`.

## Mise en service d'une mise à jour (ksocle 0.5.6, socle 0.0.2)

1. **Serveur** : `voies.installer(app, socle, moteur.appeler, actif=moteur.actif)` ; `chemins=` si l'appli a déjà les siens,
   `utilisateur=` si le vérificateur root attend un compte fixe.
2. **Moteur root** : `voie_etat`, `voie_decision`, `maj_activer`, `redemarrage_complet`, `reglages_ecrire`. Il vérifie la
   confirmation de chaque action. **Toute écriture de `voies` doit être classée comme un affaiblissement**, même sans
   changement, sinon `reglages_ecrire` l'accepterait sans vérifier le mot de passe.
3. **Page** : charger `socle/voies.js` après `socle/socle.js`, puis :
```js
const V = panneauVoies(ctx, { surFin: recharger });
zone.querySelector('#im-voies').replaceChildren(V.el);   // après chaque rendu : V.el garde la progression
V.alertes(alertes);                                      // celles en « -maj-retenue » s'affichent dans la carte
ctx.intervalle(() => { if (!V.enCours()) recharger(); }, 30000);
```
Exemple (API simulée) : `web/charte/voies-exemple.html`. Captures : `tools/captures-voies.py`, qui n'efface aucune image.

## Fichier de setup (ksocle 0.5.7)

1. **Page** : rien à copier, elle est dans la copie figée (`_vendor/ksocle/page_setup/`, sources Rust comprises). Écrire `appliance/setup/setup.json` (`appli`, `label` = `SOCLE_LABEL`, `logo` : icône, clair,
   sombre ; `plus` : réglages propres, `secret` pour les chiffrer), puis pendant l'étape « livrables »
   `python3 -I _vendor/ksocle/page_setup/generer.py setup.json --version <v> --sortie <appli>-setup.html`, avant la signature de `SHA256SUMS`. Python seul : le module WebAssembly est
   déjà compilé (`generer.py --coeur` le refait, Rust requis ; un test refuse un module qui ne correspond plus aux sources).
2. **Premier démarrage** (root) : `setup.charger(appli, label, plus)` → `None` sans fichier, `(document, propriétés, source)`, ou
   `SetupErreur` (`texte('fr')`, `texte('en')`). Les propriétés ont les clés des propriétés OVF, plus `timezone` et `admin_hash`. Le fichier passe
   avant l'OVF, n'est lu que sans configuration signée, et un refus ne bloque jamais : alerte, ligne à la console, suite à la main.
3. **Installateur** : `SOCLE_INSTALLATION_AUTO` répond `setup.installation(document)` ; `SOCLE_INSTALLATION_QUESTIONS` recopie les propriétés sur
   le disque installé.
4. **Règle ajoutée** : la mettre dans `ksocle/setup.py` ET `ksocle/page_setup/src/commun.rs`, avec un cas dans `tests/donnees/setup-corpus.json`.

Dans une appliance à deux images, tout cela est fait par `ksocle.appliance` : voir [appliance.md](appliance.md).

## Profils

`ksocle.modules('local')` : tout, y compris `ksocle.admin`. `ksocle.modules('client')` : sans `ksocle.admin`. Une
appli « client » n'importe jamais `ksocle.admin` ; `ksocle.exiger('client', 'admin')` lève `ErreurProfil`.

**Profil léger** (ksocle 0.5.6, appli à un seul compte administrateur, sans SSO ni annuaire : kigrate) : profil `local`
avec `Appli(…, compte_unique=True, acces=("comptes", "totp"))`. L'API refuse un second compte (409 `compte.unique`), les
onglets OIDC, Active Directory et jetons n'existent pas ; page Sécurité, coupure et alertes restent celles du socle.

## Compatibilité .kbak

Le format v1 est figé (`docs/norme-sauvegarde-applis.md` du workspace). `tests/test_croise.py` lit les fichiers des
cinq lignées publiées avant ksocle (`tests/donnees/`) ; toute version de ksocle doit continuer à les lire.

## Mise à jour en Docker : ksocle-maj

(ksocle 0.5.0, ksocle-maj 0.1.0, 2026-12-28.) Une appli livrée en image Docker ne se remplace pas elle-même : il faut
un tiers qui parle au moteur Docker. Le donner à l'appli (socket `docker.sock` monté dedans) revient à lui donner
root sur l'hôte : n'importe quelle faille de l'appli deviendrait une prise de contrôle de la machine. ksocle livre
donc un petit service séparé, **ksocle-maj**, avec trois règles :

- **désactivé par défaut** : profil compose `maj` (`docker compose --profile maj up -d`, ou `COMPOSE_PROFILES=maj`
  dans `.env`). Les services sans `profiles` démarrent toujours, ceux du profil seulement s'il est activé ;
- **seul à voir Docker**, et encore au travers d'un **proxy de socket filtrant** ; l'appli ne touche jamais au
  socket, elle parle à ksocle-maj en HTTP sur un réseau interne, avec un jeton ;
- **une seule chose possible** : passer les conteneurs des services nommés d'UN projet compose (label
  `com.docker.compose.project`) à une version plus récente de la MÊME image, vérifier leur santé, revenir en arrière.

### Modes de la page Mises à jour

`ksocle.conteneur.mode()` choisit ce que montre la page (`resume()["mode"]`) :

| Mode | Détection (dans cet ordre) | Page Mises à jour |
|---|---|---|
| forcé | `KSOCLE_MODE` = `appliance` / `docker` / `kubernetes` / `autre` | selon la valeur |
| `kubernetes` | `KUBERNETES_SERVICE_HOST` | « version X disponible » + `helm upgrade <appli> <chart> --reuse-values --set image.tag=<version>` (ou Argo CD / Flux) |
| `docker` | `/.dockerenv` ou `/run/.containerenv` | service actif et empreinte annoncée : bouton **Mettre à jour vers X** ; sinon « version X disponible » + `docker compose pull && docker compose up -d` |
| `appliance` | `boot=socle` dans `/proc/cmdline` | mise à jour par image du système immuable (page Système immuable) |
| `autre` | rien de ce qui précède | version disponible, pas de commande |

Le conteneur est testé avant l'appliance : dans un conteneur, `/proc/cmdline` est celui de l'hôte.

### Côté appli (Docker)

- Variables (facultatives) : `<APPLI>_MAJ_SERVICE` (défaut `http://ksocle-maj:8090`, `http://hôte[:port]` seulement)
  et `<APPLI>_MAJ_JETON` (défaut `/run/ksocle-maj/jeton`). Le jeton est **relu dans le fichier à chaque appel**
  (ksocle-maj en tire un nouveau à chaque démarrage) ; jamais de variable d'environnement qui le contiendrait.
- `Maj.verifier()` lit la release ; en mode `docker`, si elle est plus récente, il lit aussi le fichier joint
  `<appli>-<version>-image.json` (`{"image", "version", "digest"}`, https seulement, 64 Kio au plus) et garde
  l'empreinte si l'image est bien celle de l'appli (`ksocle.conteneur.lire_annonce`). Puis `lire_service()`.
- API : `GET /api/v1/updates/service` (état du service et de la dernière mise à jour) ;
  `POST /api/v1/updates/apply {"version", "confirmation"}` (administrateur ; compte local : mot de passe redemandé ;
  audit `update.apply`, refus compris). Refus lisibles (409) : mode, service absent, pas de mise à jour, empreinte non
  annoncée ; erreurs du service relayées (409 / 422 / 429) ou 502.
- Page (`socle.js`) : ligne « Installation », bouton, carte « Service de mise à jour » (état, dernière opération,
  journal), suivi toutes les 3 s pendant au plus 15 min, rechargement à la fin ; démonstration sans serveur :
  `web/charte/acces-exemple.html?maj=docker|echec|sans|appliance|kubernetes`.

### Côté compose

Bloc de référence complet, à recopier : [`ksocle-maj/compose-exemple.yml`](../ksocle-maj/compose-exemple.yml)
(vérifié par `tests/test_ksocle_maj.py`). Trois services dans le profil `maj` :

| Service | Rôle | Accès |
|---|---|---|
| `ksocle-maj-init` | une fois : `chown 10001` du volume du jeton | aucun réseau |
| `ksocle-maj` | service de mise à jour (port 8090, non publié) | réseaux internes `maj` (avec l'appli) et `maj-docker` (avec le proxy) ; volume `ksocle-maj-jeton` en écriture |
| `ksocle-maj-proxy` | proxy filtrant du socket (même image, `python -m ksocle_maj proxy`) | réseau interne `maj-docker` seul ; seul à monter le socket Docker (un socket monté `:ro` reste utilisable en écriture : la protection est le filtrage du proxy, pas le montage) |

L'appli monte `ksocle-maj-jeton:/run/ksocle-maj:ro` et rejoint le réseau `maj`. Réglages de ksocle-maj :
`KSOCLE_MAJ_PROJET` (nom du projet compose, = `name:` du fichier), `KSOCLE_MAJ_DEPOT` (`ghcr.io/<propriétaire>/<appli>`),
`KSOCLE_MAJ_SERVICES` (services à mettre à jour, séparés par des virgules ; jamais ceux de ksocle-maj),
`KSOCLE_MAJ_SOURCE` (label `org.opencontainers.image.source` exigé, facultatif), `KSOCLE_MAJ_EMPREINTE` (1 par
défaut : empreinte exigée), `KSOCLE_MAJ_DELAI_SANTE` (30 à 3600 s, 300 par défaut). Proxy :
`KSOCLE_MAJ_GID_DOCKER` (groupe du socket sur l'hôte, `stat -c %g /var/run/docker.sock`) et `KSOCLE_MAJ_SOCKET`
(socket rootless par exemple). Le proxy reçoit les mêmes `KSOCLE_MAJ_PROJET`, `KSOCLE_MAJ_DEPOT`, `KSOCLE_MAJ_SERVICES`
(il filtre avec) et `KSOCLE_MAJ_PROXY_CLIENT` (nom du seul client admis, `ksocle-maj`).

Images figées : busybox par empreinte (`busybox:1.37@sha256:…`) ; ksocle-maj par version exacte (`0.1.1`) dans le
dépôt, et par empreinte dans le `docker-compose.yml` joint à la release : le job `annonce` du workflow de l'appli
résout l'empreinte de `ksocle-maj:X.Y.Z` (`docker buildx imagetools inspect`) et échoue si une image du compose
publié n'est pas épinglée (seule l'image de l'appli garde la version choisie dans `.env`).

Le workflow de l'appli publie l'image au tag puis joint `<appli>-<version>-image.json` (empreinte de l'index
multi-architecture rendue par `docker/build-push-action`) à la release : voir `.github/workflows/image.yml` de
kastel, kigrate, kstore-vcenter, kisk, kyslog.

### Ce que fait ksocle-maj

`POST /v1/maj {"version", "empreinte"}` (jeton `Authorization: Bearer`, comparaison à temps constant, 5 échecs en
60 s → 429 pendant 60 s ; corps JSON de 4 Kio au plus, clés `version` et `empreinte` seules) :

1. contrôles synchrones (refus 409 / 422 sans rien toucher) : SemVer `X.Y.Z`, empreinte `sha256:<64 hex>`, chaque
   service présent, image actuelle du même dépôt, version actuelle (label `org.opencontainers.image.version`)
   lisible et plus ancienne, pas de reste d'une opération précédente, une seule opération à la fois ;
2. `docker pull depot:version`, puis l'image tirée doit porter le label de version attendu, la source attendue et
   l'empreinte annoncée dans ses `RepoDigests` (`depot@sha256:…`) ; sinon refus, rien n'est arrêté ;
3. pour chaque service : arrêt, renommage en `<nom>-ksocle-ancien`, création du nouveau conteneur **depuis la
   configuration de l'ancien** (Config, HostConfig, réseaux ; seuls l'image et ses valeurs héritées changent :
   variables, commande, labels de l'ancienne image retirés), contrôle de l'identifiant d'image, démarrage ;
4. attente de la santé : `healthy` → réussi ; `unhealthy`, arrêté, redémarrages ou délai dépassé → **retour
   arrière** (nouveau conteneur supprimé, ancien renommé et redémarré, dans l'ordre inverse) ; sans healthcheck :
   en marche et stable 20 s ;
5. l'ancien conteneur est supprimé (jamais ses volumes : `v=0`).

Garde-fous : conteneurs `docker compose run` (`com.docker.compose.oneoff=True`) jamais repris ; un seul conteneur en
marche par service (répliques refusées) ; nom `<nom>-ksocle-ancien` libre sur tout l'hôte et assez court ; le pas est
noté avant l'arrêt, donc un renommage ou une création ratés relancent l'ancien conteneur ; toute exception mène au
retour arrière ; `MaskedPaths` / `ReadonlyPaths` ne sont pas recopiés (valeurs par défaut du moteur, sauf
`systempaths=unconfined`) ; volumes anonymes repris par leur nom.

**Reprise** : l'opération en cours est écrite dans `operation.json` (volume du jeton, 0600). Si ksocle-maj est coupé
pendant une mise à jour, `reprendre()` au démarrage suivant termine le travail : nouvelle version complète et saine →
anciens conteneurs supprimés ; sinon retour arrière complet. Fichier illisible ou retour arrière impossible : le
fichier reste, rien n'est touché et toute nouvelle mise à jour est refusée (journal du service). Un conteneur n'est
pris pour « le nouveau » que s'il porte l'image visée et a été créé après le début de l'opération (jamais un conteneur
recréé entre-temps par `docker compose up -d`) ; si l'ancien a disparu, rien n'est touché et l'opération est close.
Après vérification à la main : `docker compose exec ksocle-maj python -m ksocle_maj oublier` puis
`docker compose restart ksocle-maj`. Sans fichier, un `<nom>-ksocle-ancien` sans `<nom>` est remis en service.

Serveur : 10 s par lecture et 30 s par requête, 8 connexions à la fois (503 au-delà), 16 Kio d'en-têtes, jeton
effacé à l'arrêt. Annonce de l'image : https, 3 redirections au plus, hôtes de la forge de la source seulement
(GitHub et son stockage des fichiers joints, ou l'hôte GitLab configuré), 64 Kio.

`GET /v1/etat` (jeton) : conteneurs gérés, dernière opération et son journal. `GET /v1/sante` (public, sans détail).

### Proxy de socket : choix et limites

Choix : **proxy maison** `ksocle_maj/proxy.py` (même image que ksocle-maj, bibliothèque standard, non root, seul à
monter le socket). Les proxys filtrants existants regardent la méthode et le chemin (liste blanche d'expressions
régulières, ou sections d'API `CONTAINERS=1`, `POST=1`) : ils laissent passer, pour une route admise, n'importe quelle
requête et n'importe quel corps — `images/create?fromSrc=<URL>` (le démon télécharge depuis le réseau de l'hôte),
`containers/create` d'un conteneur privilégié qui monte `/`, arrêt ou suppression de n'importe quel conteneur de
l'hôte. Écarté aussi : le socket brut dans ksocle-maj, même en `:ro` (le `:ro` d'un socket Unix n'empêche pas d'écrire
dedans, l'API entière reste ouverte).

Périmètre réel (API Docker Engine épinglée en `v1.44`, Docker 25 et plus ; chemins ancrés, clés de requête exactes,
une valeur chacune ; tout le reste : 403) :

| Méthode | Chemin | Ce qui est admis |
|---|---|---|
| GET | `_ping` | sans paramètre ; seul appel admis depuis `127.0.0.1` (healthcheck) |
| GET | `containers/json` | `filters` = exactement `label=com.docker.compose.project=<projet>` ; réponse refiltrée |
| GET | `containers/<id>/json` | conteneur étiqueté projet + service géré (pas `oneoff`), sinon 403 |
| GET | `images/<réf>/json` | `<dépôt>:X.Y.Z`, `<dépôt>@sha256:…` ou `sha256:<id>` |
| POST | `images/create` | `fromImage=<dépôt>&tag=X.Y.Z` seulement, sans corps |
| POST | `containers/create` | corps lu strictement puis réécrit (ci-dessous) ; `name=<nom>` d'un conteneur existant du service ; image `<dépôt>:X.Y.Z` **plus récente** que celle qui tourne ; étiquettes projet + service ; réglages sensibles de `HostConfig` (privilèges, capacités, périphériques, espaces de noms, `NetworkMode`, `Binds`, sécurité, sysctls, ports, journaux, DNS, limites de mémoire / processus / CPU, politique de redémarrage…) identiques à l'existant ; montages déjà présents sur l'existant, lecture seule gardée ; réseaux, alias et adresses (IP, MAC) de l'existant seulement ; étiquettes de l'existant (hors étiquettes d'image) : jamais une étiquette lue par un outil de l'hôte ajoutée ; `Cmd` / `Entrypoint` absents ou identiques ; utilisateur imposé par le compose repris tel quel, jamais root (`0`, `00`, `1000:0`, `root`) si l'existant ne l'était pas ; `MaskedPaths` / `ReadonlyPaths` absents ou identiques |
| POST | `containers/<id>/start`, `stop` (`t` ≤ 600), `rename` (`name` = nom actuel ou `<nom>-ksocle-ancien`) | conteneur du projet |
| DELETE | `containers/<id>` | conteneur du projet, `force=1` seul (jamais `v=1`) |

Corps de création : le moteur le décode en Go (`encoding/json`), qui associe les champs sans tenir compte de la casse
et garde la dernière valeur, quand Python distingue `HostConfig` et `hostconfig`. Le proxy refuse donc toute clé en
double, tout champ hors de l'API v1.44 ou à une autre casse, toute clé non ASCII dans les cartes (étiquettes,
options), puis envoie au moteur **sa propre réécriture** (`json.dumps` de l'objet contrôlé), jamais les octets reçus.
Corps en `Content-Length` seulement (découpage refusé), 1 Mio au plus ; adresse absolue refusée ; l'identifiant
complet du conteneur contrôlé est relayé (jamais le nom reçu) ; 30 s pour lire une requête ; client admis : le nom
`ksocle-maj` résolu sur le réseau interne (nom vide : le proxy refuse de démarrer). Ce que le proxy laisse encore :
les variables d'environnement, le dossier de travail, les volumes anonymes et le healthcheck du conteneur recréé (dans
l'image du dépôt de l'appli, avec les droits et les données que le conteneur avait déjà : rien de plus sur l'hôte). Tests :
`tests/test_ksocle_maj_revue.py` (règles, et mise à jour complète puis retour arrière à travers le proxy en HTTP réel).

Chaîne de fabrication : actions GitHub épinglées par SHA (Dependabot les suit), droits minimaux par job
(`packages: write` au seul job `image`), `persist-credentials: false`, aucun cache de construction, dépendances de test
installées par empreinte (`pip install --require-hashes`), images de base `tag@sha256`, attestation de provenance
signée (Sigstore) poussée avec l'image : `gh attestation verify oci://ghcr.io/<propriétaire>/<appli>@<empreinte>
--owner <propriétaire>`. L'image et l'annonce de son empreinte viennent du même compte GitHub : l'empreinte protège
contre un registre ou un tag modifié après coup, pas contre ce compte compromis (l'attestation dit quel workflow a
construit l'image). Revue : [`docs/securite/ksocle-maj-0.1.0.md`](securite/ksocle-maj-0.1.0.md).

**Limite connue** : après une mise à jour par le bouton, si `.env` épingle `<APPLI>_VERSION`, il faut y écrire la
nouvelle version (sinon un `docker compose up -d` ultérieur reviendrait à l'ancienne) ; avec `latest`, lancer
`docker compose pull` avant le prochain `up -d`. Le journal de l'opération le rappelle.

### Kubernetes

Pas de ksocle-maj : le déploiement suit `image.tag` (ou `image.digest`) du chart Helm, changé par
`helm upgrade --reuse-values --set image.tag=<version>` ou par Argo CD / Flux qui suivent le dépôt Git. Exemple :
chart `deploiement/helm/kastel` de kastel.

### Sources

- Docker, bonnes pratiques de construction (utilisateur non root, étapes multiples) :
  https://docs.docker.com/build/building/best-practices/
- Dockerfile, `HEALTHCHECK` : https://docs.docker.com/reference/dockerfile/#healthcheck
- Labels OCI (`org.opencontainers.image.*`) : https://github.com/opencontainers/image-spec/blob/main/annotations.md
- Images multi-architecture (buildx) : https://docs.docker.com/build/building/multi-platform/
- Profils compose : https://docs.docker.com/compose/how-tos/profiles/
- API Docker Engine (v1.44, filtres `label`) : https://docs.docker.com/reference/api/engine/version/v1.44/ ;
  historique des versions : https://docs.docker.com/reference/api/engine/version-history/
- Protéger le socket du démon : https://docs.docker.com/engine/security/protect-access/
- Proxys de socket qui filtrent par chemin ou par section (comparés, non retenus) :
  https://github.com/wollomatic/socket-proxy, https://github.com/Tecnativa/docker-socket-proxy
- Attestations de provenance (`actions/attest`, `gh attestation verify`) : https://github.com/actions/attest ;
  https://docs.github.com/en/actions/security-guides/using-artifact-attestations-to-establish-provenance-for-builds
- Durcissement des workflows (actions épinglées par SHA, `GITHUB_TOKEN` minimal) :
  https://docs.github.com/en/actions/security-for-github-actions/security-guides/security-hardening-for-github-actions
- pip, mode empreintes (`--require-hashes`) : https://pip.pypa.io/en/stable/topics/secure-installs/
- Publication d'images avec GitHub Actions (empreinte en sortie) : https://docs.docker.com/build/ci/github-actions/
