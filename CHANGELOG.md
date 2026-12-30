# Changelog — ksocle-immuable-app

## 0.6.0 — non publiée (branche `socle-separe`)

### Ajouté
- **Moteur commun des appliances** (`ksocle.appliance`, `docs/appliance.md`) : configuration signée, premier démarrage, console, moteur root,
  voies de mise en service, bannière, coupure, page « Système immuable », unités systemd. L'appli ne garde qu'une déclaration.
  `ksocle.appliance.controle` refuse toute copie ; essais communs dans `essais/appliance`, posés par `tools/integrer.py --essais`.
- **Page de setup dans la bibliothèque** (`ksocle/page_setup/`, ex-`page-setup/`) : une appli ne garde que `setup.json` ; `controle` refuse une copie.
- **Écart de configuration** : réglages réels comparés à la version signée ; une personne garde les réglages en service ou remet la version.
- **Copie de la configuration signée sur la destination de sauvegarde** (`config-destination`, suffixe `.kconf`) : liste, lecture, reprise.
- Page Système : serveurs de temps et synchronisation, certificat de l'appliance.
- **Accès système** : mot de passe root, shell à la console et SSH ouverts pour une durée, clés, réseaux, bandeau sur toutes les pages ;
  remplace le mode maintenance et le compte `<appli>-ops`. `root_password` au déploiement (OVF, fichier de setup).
- **Réinitialiser l'appliance** (`SOCLE_REINITIALISER`, `reglages-effacer`, `tables_reglages`) : réglages seuls, ou réglages et données.
- **OIDC : autorité de certification privée** (`ca_pem`) : fournisseur interne au certificat signé par l'entreprise. Dans la page Accès, la
  configuration exportée et la reprise. Le secret du client enregistré ne sert plus après un changement d'émetteur ou d'autorité.
- `coupure-suite` : audit et e-mail après une remise en service à la console.
- Déclaration : `paquet` (nom du paquet Python du service), `uid=0` (service root), `port_https=443` servi en direct, `assouplir`
  (écarts de l'unité systemd, avec leur raison), `occupe` (ce qu'aucun redémarrage planifié ne doit couper).
- `travaux` : `avance()`, `suite`, `annonce_exigee`, pour un travail qui dure des jours.
- `ctl.secours` : `version`, et `ouvrir` pour l'appli qui a sa propre sauvegarde (destination de la configuration signée ; `None` : aucune).
- Déclaration : `appelants` (autres comptes du moteur root, chacun sur son socket et ses seules actions), `unites` et `sante_plus`
  (santé de plusieurs services), `premier` et `services` (gestes du démarrage, environnement des autres services), `deploiement`
  (une fois, à la mise en service), `setup_plus`, `entree`, `unite_propre` (service root dont l'unité est celle de l'appli).
- `occupe` rend (en cours, bloqués). `tables_reglages` accepte `.db`.
- **Retour de configuration** (`Format.REVENIR`, `revenir`, crochet `SOCLE_CONFIG_REVENIR`) : seuls l'identité, le renvoi syslog et la langue
  reviennent par défaut ; un accès retiré, un groupe ou un secret changé depuis n'est jamais rendu. `Format.publique` : la page ne reçoit
  aucun secret.
- `controle` : `--appliance`, `--declaration`, `--nom`, `--essais` pour une autre arborescence que `appliance/<appli>_socle`.
- Commandes lancées par root sous le compte du service : mêmes programmes permis que l'unité (`assouplir['ExecPaths']`).
- Redémarrage accordé (nettoyage, bascule) : aucun travail neuf ne démarre jusqu'à l'arrêt ; levé si le redémarrage est abandonné.

### Modifié
- **Nom du projet : `ksocle-immuable-app`**, dépôt <https://github.com/komavil/ksocle-immuable-app> (À propos, page « Système immuable »,
  métadonnées du wheel, documentation). Paquet Python, wheel, `_vendor/ksocle` et image `ksocle-maj` gardent leur nom.
- Configuration signée illisible : version valable précédente, sinon alerte ; ce n'est plus pris pour un premier démarrage.
- `controle` exige `SOCLE_REINITIALISER` et `SOCLE_COULEUR`, refuse `SOCLE_COMPTE_MAINTENANCE` et `<appli>-ops`.
- Fichier de setup : un secret qui contient un saut de ligne est refusé.
- Page « Système immuable » : ouverte aussi quand le serveur donne la liste de ses pages ; tableaux défilants au téléphone ; vert (clair) et
  rouge (sombre) de la charte au contraste 4,5 sur leur fond.
- `enroll-code` rend le code 3 quand un administrateur existe déjà.

## 0.5.7 — non publiée (branche `socle-separe`)

### Ajouté
- **Erreur fatale au démarrage déclarée au système** (`ksocle/demarrage.py`) : base illisible, migration refusée, port pris ou configuration
  invalide écrits au journal avec un `MESSAGE_ID` convenu. Le socle de l'appliance revient aussitôt à la version précédente et montre la
  cause. Rien à changer dans une appli qui passe par `Appli.depuis_env`. `tests/test_demarrage.py`.
- **Fichier de setup** (`ksocle/setup.py`, `page-setup/`) : une page HTML autonome `<appli>-setup.html` par appli prépare nom, réseau, DNS, NTP,
  langue, compte administrateur et installation sans question, sans aucun accès réseau ; elle enregistre le fichier et une image ISO étiquetée
  `<LABEL>-CFG`, relus au premier démarrage. Mêmes règles des deux côtés (WebAssembly et Python, corpus commun). Mot de passe haché, secrets
  chiffrés. `<APPLI>_ADMIN_PASSWORD_FILE` accepte l'empreinte. `tests/test_setup.py`, `page-setup/tests/corpus.rs`.
- **Numéros à suffixe** (`ksocle/version.py`) : `x.y.z-alpha`, `-beta`, `-rc`, classés avant `x.y.z`. Une seule forme et un seul ordre pour la
  page « Mises à jour », `ksocle.maj`, les sauvegardes, l'image Docker annoncée et le service `ksocle-maj` (0.1.1), qui a les siens (image
  séparée). Avant, `0.0.1-alpha` et `0.0.1` étaient égaux : la version finale n'aurait jamais été proposée. `tests/test_numero_alpha.py`.
- **Sauvegardes d'avant la remise à zéro des numéros** : l'en-tête `.kbak` porte `generation` (1). Un fichier sans génération vient d'une version
  d'avant, donc plus ancienne quel que soit son numéro (1.9.1 → 0.0.1-alpha) ; à génération égale, la version plus récente reste refusée ;
  une génération inconnue aussi. L'en-tête est authentifié par le chiffrement.

### Modifié
- **Adresse des publications** : organisation GitHub `komavil` (menu d'aide, À propos, `ksocle-maj`). Une ancienne source de mise à jour par
  défaut, gardée en base ou dans une sauvegarde, devient la nouvelle à la lecture ; un dépôt choisi par l'administrateur n'est pas touché.

### Corrigé
- Liste des sauvegardes d'une destination : version lue aussi quand elle porte un tiret.
- **Mises à jour** : le motif d'une vérification impossible (« aucune release publiée »…) restait en français dans l'interface anglaise.
  `tests/test_maj_page.py`.
- **Commandes de secours** (`ksocle.admin.ctl.secours`) : `enroll-code`, `reset-admin` et `acces-lire` n'importent plus l'appli. Lancées avant
  le service avec un délai de 60 s, elles pouvaient commencer une migration de base et être tuées en route. `tests/test_ctl_secours.py`.

## 0.5.6 — non publiée (branche `socle-separe`)

### Corrigé
- **Journal d'audit en anglais** : l'objet écrit par l'appli elle-même (« révision 1 ») restait en français ; l'appli le traduit par
  action (`window.SOCLE.audit`), les noms saisis restent tels quels. `tests/test_audit_page.py`.

### Modifié
- **`tools/scan-cve-sbom.py`** : une faille au seuil sans correctif que Debian classe `nodsa` ou « sans importance » pour la
  version de l'image ne bloque plus la publication ; elle reste listée et comptée à part (`non_bloquants_debian`,
  `classement_debian`). Non classée, `undetermined`, fin de support, donnée illisible, correctif non repris : bloquante comme
  avant. Page Sécurité et paquet `ksocle` inchangés. `tests/test_cve.py`.
- **Menu d'aide** : sans base réglée, les entrées mènent au dépôt public de l'appli (le site produit demande une connexion).
  `aide_base` / `<APPLI>_AIDE_BASE` : chemins par langue inchangés. Citations retirées des commentaires.
- `outils/tester-applis.sh` : dossier du dépôt de klab réglable (`KSOCLE_DOSSIER_KLAB`).

### Ajouté
- **Reprise d'une administration existante** (`ksocle/admin/reprise.py`) : une appli qui avait ses propres comptes, jetons,
  réglages et journal passe sur `ksocle.admin` sans rien perdre ; anciens jetons encore acceptés ; ancienne copie scellée
  convertie, elle fait toujours foi. `docs/admin.md` ; `tests/test_reprise.py`.
- **Pages au choix** (`Appli.pages`), étapes propres de l'assistant, accès propres scellés avec ceux du socle, **profil
  léger** à un seul compte. `tests/test_profil_admin.py`.
- **Page Journaux** (facultative) : serveur syslog distant (UDP, TCP, TLS), message d'essai, paquet de support.
- **Coquille d'interface commune** (`web/socle/langue.js`, `noyau.js`, `coquille.js`, `coquille.css`) : barre du haut, menu,
  routage, connexion, assistant, session perdue, téléphone. Facultative. `docs/integration.md` ;
  `tests/test_coquille_page.py`.
- `Appli.confirmer_acces` : identité redemandée avant ce qui ouvre un accès (OIDC, AD, compte, jeton administrateur).
- `Appli.reglages_scelles` : réglages gardés avec les accès scellés (serveur d'e-mail, syslog) ; `Socle.methodes_supplement` :
  clés publiques propres à l'appli dans `/api/v1/auth/methods`.
- Page Sécurité d'une appliance à deux images : l'image à mettre à jour est dite pour chaque faille.
- `sceau.operation_moteur(titres=)` : titres propres à l'appli pour les alertes écrites par le moteur root.
- À propos : encart de mise à jour retiré quand l'appli a sa propre page « Mises à jour ». Téléphone : barre du haut sans
  débordement ; plus aucun texte sous 12 px.
- Rapport d'alertes hebdomadaire (le lundi). Assistant : commande `reset-admin` d'une appliance.
- **Mises à jour sans vrai redémarrage** (appliance immuable, socle 0.0.2) : routes communes `ksocle/admin/voies.py` et écrans
  `web/socle/voies.js` de la page « Système immuable ». Voie choisie et raison, voies écartées, travail qui fait attendre,
  progression à travers la coupure, coupure mesurée, historique, voies permises, première relance directe du noyau (console
  à portée exigée), « Redémarrage complet » toujours possible. Droits et confirmation contrôlés par le serveur ; jetons d'API
  refusés. `docs/admin.md`, `docs/integration.md` ; `tests/test_voies.py`, `tests/test_voies_page.py` ; captures :
  `tools/captures-voies.py`.

### Sécurité
Revue par trois experts de l'administration commune ; preuves : `tests/test_sessions_et_alias.py`.
- **Anciens chemins 1.x** (`/api/acces/installation/*`) : un jeton d'API ou une session volée pouvait créer un second
  administrateur sans confirmation ni trace. Jeton refusé, identité redemandée (`confirmer_acces`), création dans le journal.
  Même règle pour `DELETE /api/acces/locaux/{compte}`. Ces chemins ne sont plus servis par une appli qui a une `reprise`
  (elle ne les a jamais eus) ; `Appli.alias_1x` force l'un ou l'autre.
- **Déconnexion et changement de mot de passe ferment vraiment la session** : une copie du cookie ne vaut plus rien. Les
  sessions ouvertes avant cette version demandent une nouvelle connexion.
- **Enrôlement de la double authentification** : seul le premier QR code confirmé compte.
- **Remise en service depuis la console** : le journal et l'e-mail sont écrits sous le compte du service ; root ne suit plus
  un lien posé dans son dossier.
- **Reprise rejouée sur un ancien stockage abîmé** : le service démarre avec les accès de la copie scellée ; `reset-admin` marche
  toujours.
- **Réglages de session abîmés** machine éteinte : plus d'interface en erreur.
- **Un secret enregistré n'est jamais envoyé à un autre serveur que le sien** : serveur ou port d'envoi changé, chiffrement retiré,
  autre annuaire, autre fournisseur OIDC, autre destination de sauvegarde (empreinte SSH comprise) = mot de passe à saisir à
  nouveau. Un import de configuration avec ses secrets n'est pas concerné.
  Applis au moteur `ksocle.appbackup` : `mot_de_passe_ailleurs(avant, nouvelle)`. `tests/test_secrets_et_cible.py`.
- Code à usage unique en chiffres non latins : refusé au lieu d'une erreur 500. Téléphone : titres de carte sur plusieurs lignes
  jamais coupés.
- Identité redemandée aussi pour créer un jeton opérateur (un jeton d'API ne crée plus que des jetons de lecture), couper la
  sauvegarde planifiée ou réduire le nombre de copies gardées (`Appli.confirmer_acces`).
- **Un service compromis ne confirme plus une action root avec un compte qu'il s'est fabriqué** (`ksocle.confiance`) : root garde la
  liste des administrateurs approuvés dans un sceau à part ; un compte créé, promu ou au mot de passe changé n'y entre qu'avec le mot de passe d'un
  administrateur déjà approuvé, ou à la console (`approuver`). Un code TOTP ne suffit plus pour ces gestes. Une alerte nomme
  chaque accès approuvé par un autre ; `approuver --ad` montre le réglage avant de l'approuver ; les preuves d'une session AD sont
  freinées comme les autres. Cas qui restent ouverts : `docs/integration.md`. Pour les applis qui le demandent (`Appli.confiance`). `tests/test_confiance.py`.
- **Sauvegarde et session volée** : changer la phrase ou la destination, créer une sauvegarde avec une autre phrase, ou exporter la
  configuration avec ses secrets, redemande l'identité (`confirmer_acces`).
- **Changer son mot de passe ne déconnecte plus** quand la session devait aussi être prolongée.
- Retour à une révision de configuration : tout ou rien, comme l'import.
- **Recherche de mise à jour** : une réponse mal faite de la source n'arrête plus la recherche périodique. `tests/test_maj_boucle.py`.

### Corrigé
- Profil à un seul compte : page Accès & sécurité branchée en entier ; plus de réinitialisation du second facteur ni de ligne
  « passerelle » sans objet.
- Assistant Setup : l'écran de l'appli passe avant celui du socle quand les deux ont la même route.
- Contrôle périodique des failles : un résultat abîmé sur le disque ne l'arrête plus.
- Alerte dont l'e-mail n'est pas parti : nouvel essai toutes les 15 minutes tant que le problème dure.
- Reprise : dates entières d'un ancien jeton rendues comme la base les garde (fausse alerte « accès modifiés »). Téléphone : barre du
  haut sans débordement avec un nom d'appli long.
- Journal d'audit des alertes : champs connus seulement, un mot de passe envoyé par erreur n'y est plus recopié.

### Inchangé
- Une appli qui n'utilise aucun de ces champs garde les mêmes routes ; `/api/v1/auth/methods` rend en
  plus `pages`.

## 0.5.5 — non publiée (branche `socle-separe`)

### Ajouté
- **Accès scellés des applis bâties sur `ksocle.admin`** (`ksocle/admin/scelles.py`) : comptes, double authentification,
  jetons, connexions OIDC / AD et enrôlement ; une restauration posée sur le disque machine éteinte ne change jamais les
  accès ; clé des sessions en RAM. Actif seulement si l'unité du service donne `<APPLI>_SCEAU_SOCK`.
  `tests/test_sceau_admin.py`.

### Corrigé
- **Table d'accès recréée si sa clé primaire a été retirée** machine éteinte : les écritures de l'appli échouaient ensuite.
  Réglages qui ne sont pas des accès gardés. `tests/test_sceau.py`.
- **`reset-admin` pendant que le service scelle un changement** (revue SYS-2) : la copie finale est toujours celle de la
  base. La console attend quelques secondes (`demarrer(patience=PATIENCE_S)`) au lieu d'annuler le changement en cours.
- **`sceau.geste_console`** : `reset-admin` et `enroll-code --new` d'une appli `ksocle.admin` ne scellent jamais un compte
  ajouté sur le disque que le service n'a pas encore vérifié, ni l'effacement de la marque « compte initial déjà créé ».
- Messages d'attente et de partition absente : le geste utile est de redémarrer la machine.
- `DepotSocle(nom=…)`, `Garde(messages=…)` et `Garde.annoncer` : le même mécanisme pour un autre état que les accès (clé d'un cluster).

## 0.5.4 — non publiée (branche `socle-separe`)

### Ajouté
- **Accès scellés** (`ksocle.sceau`, constat T-13 de la revue du socle) : sur une appliance, les comptes, la double
  authentification, les jetons d'API et les réglages Keycloak / Active Directory sont comparés à une copie gardée sur le
  disque système (socle 0.0.2, sceau « acces ») au démarrage et à chaque connexion ; un accès changé sur le disque de
  données machine éteinte est remis et signalé ; chaque changement fait dans l'appli est scellé avant la réponse. Sans
  effet hors appliance. `docs/integration.md` ; `tests/test_sceau.py`.

### Corrigé
- **Page Sécurité muette quand `dpkg-query` est refusé au service** : message `securite.dpkg_illisible` au lieu d'une
  liste sans paquets Debian ; `test_securite.py`.
- **Page Sécurité faussement rassurante** : sans aucune base de failles (réglage d'usine), le contrôle quotidien affichait
  « Aucune CVE connue » en vert et des compteurs à 0. Le contrôle dit maintenant combien de paquets ont été comparés
  (`resultat.couverture`) : rien ou une partie seulement = message orange et « — », FR / EN ; bases demandées mais
  inutilisables = alerte `securite.non_compares`. `docs/admin.md` ; tests `test_securite.py`, `test_securite_page.py`.

## 0.5.3 — non publiée (branche `socle-separe`)

### Ajouté
- **Assistant sur une appliance** (`<APPLI>_APPLIANCE=1`, champ `appliance` de `GET /api/v1/auth/methods`) : l'aide du code
  d'enrôlement renvoie à la console de la machine au lieu de `docker logs` / `docker exec`.
- **Page Sécurité, ligne « Socle »** (onglet Durcissement) : version installée du socle du système immuable, dernière
  version publiée, état « à jour » / « en retard (de N versions) » / « inconnu », FR / EN. Données passées par l'appli :
  `socle.securite.socle = {"version", "publiee", "verifie"}` (ou fonction), `None` = ligne absente (image Docker) ;
  `ksocle.admin.securite.etat_socle`, clé `socle` de `GET /api/v1/security` ; doc `docs/admin.md`,
  `docs/integration.md` ; `tests/test_securite.py`, `tests/test_securite_page.py`.
  Champ `datee` (date signée de la publication) : au-delà de 90 jours, la ligne dit « À vérifier » et non « À jour »
  (miroir figé, A-4 de la revue du socle).
- **Paquets Debian de l'image de l'appli dans l'inventaire de la page Sécurité** (`cve.inventaire_image`) : sur une
  appliance à deux images (socle, appli), `dpkg-query` ne voit que les paquets du socle ; ceux de l'appli sont lus dans
  `/usr/lib/socle-immuable/couches/<appli>.paquets`. Sans effet ailleurs ; `tests/test_cve.py`.
- **`outils/tester-applis.sh`** : essai d'un ksocle candidat contre la suite de tests de chaque appli, sans rien
  reconstruire ni écrire dans les dépôts des applis (copie de travail temporaire, `_vendor/ksocle` remplacé) ; tableau
  réussi / échec dû au candidat / échec déjà présent / non essayée.

## 0.5.2 — 2026-12-28

Correctif de sécurité : trois défauts de 0.5.1 relevés par la revue de sécurité de kuvago 0.1.0
(`kuvago/docs/securite/0.1.0.md`, § « Défauts de ksocle 0.5.1 »), contournés jusque-là dans kuvago seul et corrigés
ici pour toutes les applis. Wheel construit depuis le dépôt (`tools/construire-wheel.py`), figé par `tools/integrer.py`.

### Sécurité
- **Ré-authentification de chaque façon de se connecter** (elle ne valait que pour les comptes locaux : OIDC, AD et
  passerelle passaient sans rien sur la suppression d'un compte, la fermeture des sessions, l'application ou le retour
  d'une configuration, la restauration, la mise à jour, les réglages de sécurité et de la coupure) :
  `Acces.reauth(identite, valeur, cookies, ip)` — compte local : mot de passe ou code TOTP ; Active Directory : mot de
  passe vérifié par liaison LDAP du compte de la session ; OIDC : nouvelle connexion chez le fournisseur (preuve à
  usage unique de la session, 401 `auth.reauth_oidc`) ; jeton d'API : refusé (403 `auth.humain_requis`) ; passerelle
  SSO : **refusée par défaut** (403 `auth.reauth_passerelle`), permise par `<APPLI>_REAUTH_PASSERELLE=1`
  (`Appli.reauth_passerelle`) ; essais freinés et écrits dans l'audit. Interface : `avecReauth` ouvre la fenêtre du
  fournisseur OIDC (dialogue « Confirmer votre identité », suivi de la preuve, geste rejoué) ou demande le mot de passe.
- **Jetons d'API exclus des gestes d'administration** (KV-ATK-01, KV-ATK-06 : un jeton administrateur se créait un
  compte local administrateur, ou fabriquait et téléchargeait un `.kbak` chiffré avec sa propre phrase, donc la clé
  maîtresse et les secrets) : le garde du socle refuse `Authorization: Bearer` (403 `auth.humain_requis`) sur les
  routes `HUMAINS_SOCLE` — accès (comptes, rôles, TOTP, jetons, OIDC, AD, sessions), sauvegarde de l'application
  (lecture comprise), assistant, mon compte, export avec secrets, aperçu / application / retour d'une configuration,
  source et lancement des mises à jour, réglages de sécurité, import de la page Sécurité, réglages de la coupure et
  des alertes. Gestes propres à l'appli : `socle.humains`, `socle.humain_requis(methode, chemin)`.
- **Clé de signature des sessions hors des sauvegardes** (`secrets/session.key` emportée par les `.kbak` : un cookie
  de session administrateur se forgeait avec la sauvegarde et sa phrase) : exclue de toute sauvegarde
  (`EXCLUS_SECRETS`, listée dans `exclus` du `meta.json`) ; une sauvegarde plus ancienne qui la contient se restaure
  sans elle ; toute restauration efface la clé en place, l'appli en tire une neuve au démarrage (les sessions ouvertes
  avant la restauration sont fermées).

### Modifié
- Une appli derrière une passerelle SSO doit régler `<APPLI>_REAUTH_PASSERELLE=1` pour garder les gestes sensibles du
  socle par la passerelle (sinon 403 `auth.reauth_passerelle`).
- Tests : `tests/test_humain_reauth.py` (40 cas) ; bancs de test du socle qui jouent un geste sensible par la
  passerelle réglés `reauth_passerelle=True`. Doc : `docs/admin.md` (« Ré-authentification et gestes réservés à une
  personne », « Clé de signature des sessions »), `docs/integration.md`.

## 0.5.1 — 2026-12-28

Premier numéro 0.5 porté par le dépôt : 0.5.0 plus la déconnexion OIDC avec `id_token_hint`. Wheel construit
depuis le dépôt (`tools/construire-wheel.py`) et figé dans les applis par `tools/integrer.py`.

### Sécurité
- **Déconnexion OIDC avec `id_token_hint`** (2026-12-28, constat à l'essai Keycloak du banc kstore : confirmation de
  déconnexion demandée) : l'id_token reçu et vérifié est gardé en mémoire du serveur avec la session (le cookie n'en
  porte qu'une référence aléatoire `sid`), jamais renvoyé par une route ni écrit dans l'audit, oublié à la
  déconnexion, à la fermeture des sessions, après 24 h ou au redémarrage ; au-delà de 8 Kio il n'est pas gardé.
  `POST /api/v1/auth/logout` construit l'URL de l'`end_session_endpoint` avec `id_token_hint`, `client_id` et
  `post_logout_redirect_uri` (OpenID Connect RP-Initiated Logout 1.0 § 2) ; session sans id_token gardé : URL d'avant
  sans hint. Journal d'accès : `id_token_hint` masqué. Tests `tests/test_oidc.py`
  (`test_deconnexion_id_token_hint`, `test_deconnexion_sans_id_token_garde`), `tests/test_securite.py` ; doc
  `docs/admin.md` (« Déconnexion chez le fournisseur »), `docs/integration.md`.

## 0.5.0 — 2026-12-28 (jamais publiée)

Numéro jamais porté par le dépôt (resté à 0.4.1 jusqu'à 0.5.1) : le wheel `ksocle-0.5.0-py3-none-any.whl` de
référence (sha256 `2b3ce2ec0a1ce3deb20a4398e47a23486e2b064464cd75807d06f351e7575fcb`) a été construit dans une
copie de l'arbre au commit `e593f0d`, numéro passé à 0.5.0, et figé dans kstore, kastel, kbmc, kassette, kigrate,
kstore-vcenter, kyslog, kisk, automation, konfora, kartovia et kompendo. Deux wheels 0.5.0 intermédiaires, construits de
la même façon depuis des commits plus anciens de la série, portent le même numéro avec moins de contenu : sha256
`759c160d…` (arbre `dc85ecb`, avant ksocle-maj et la coupure ; klab, kdeploy, kcenter) et `39dba076…` (arbre
`5d79ea7`, avant la coupure, les lectures bornées et la ré-authentification OIDC ; kertivo). Contenu de 0.5.0 : tout ce qui suit ; la déconnexion OIDC avec
`id_token_hint` n'y est pas (0.5.1).

### Ajouté
- **Coupure automatique de l'interface d'administration sur CVE des modules de connexion** (2026-12-28, idée du
  2026-12-28) : `ksocle.coupure` (moteur, bibliothèque standard) et `ksocle.admin.coupure` (page Sécurité, onglet
  « Coupure automatique ») ; **désactivée par défaut** ; deux adresses e-mail, seuil haute / critique ; modules
  PyJWT, httpx, h11, ldap3, qrcode + `socle.coupure.modules_en_plus` ; version exacte installée comparée par ksocle
  aux plages `ECOSYSTEM` d'OSV (PEP 440 ; fiches retirées, sans CVE, ou à plage douteuse écartées ; VEX respecté) ;
  détection en attente puis confirmation par un 2ᵉ contrôle au moins 30 min plus tard, attente levée après deux
  contrôles sans la CVE ; base injoignable affichée et alertée au bout de 24 h ; e-mail (CVE, module, version, ce
  qui est coupé, comment rétablir) puis coupure : `MiddlewareCoupure` (503, enveloppe ASGI la plus externe), table
  nftables `inet ksocle_coupure` et unités arrêtées par root (`systeme/coupure*.in`, `unites_systemd()`), canaux
  machine déclarés (`Appli.coupure_garder`) non coupés ; remise en service depuis la console seulement
  (`<appli>-ctl coupure question|retablir|etat|appliquer`, crochet `SOCLE_COUPURE` du socle immuable : question o/N
  à chaque connexion), CVE acquittées pour la version, audit et e-mail de remise en service ; état sur le disque de
  données (`<données>/securite/coupure.json`, partie root `<racine>/coupure-console.json`), exclu des `.kbak` ;
  routes `GET`/`PUT /api/v1/security/cutoff`, `POST …/cutoff/check`, `POST …/cutoff/test-email` ; revue de sécurité
  par 3 experts (`docs/securite/coupure-cve-0.5.0.md`, constats corrigés avec un test chacun) ; tests
  `tests/test_coupure.py`, `tests/test_coupure_page.py` ; doc `docs/admin.md`, `docs/integration.md`.
- **Mise à jour en Docker par un bouton, sans socket dans l'appli** (2026-12-28, chantier validé le 2026-12-27) :
  - **ksocle-maj** 0.1.0 (`ksocle-maj/`, image séparée `ghcr.io/gregoryrochevirt/ksocle-maj`, bibliothèque standard
    seule, non root, HEALTHCHECK, labels OCI, workflow `.github/workflows/ksocle-maj.yml` au tag `ksocle-maj-vX.Y.Z`) :
    seul détenteur de l'accès Docker, au travers de son proxy filtrant du socket (`ksocle_maj/proxy.py`, même image :
    méthode, chemin, requête et corps contrôlés pour UN projet, UN dépôt et ses services) ; passe les conteneurs des services d'UN projet compose à une version plus récente de la
    même image (SemVer, label de version, source, empreinte annoncée par la release vérifiée dans `RepoDigests`),
    recrée chaque conteneur depuis la configuration de l'ancien, attend le healthcheck, revient en arrière en cas
    d'échec, termine une opération coupée au démarrage ; jeton tiré à chaque démarrage dans un volume partagé
    (lecture seule pour l'appli), 429 après 5 échecs ; profil compose `maj`, **désactivé par défaut** ; bloc de
    référence `ksocle-maj/compose-exemple.yml` ;
  - `ksocle.conteneur` : mode d'installation (appliance, docker, kubernetes, autre ; `KSOCLE_MODE` pour forcer),
    commande de mise à jour du mode, annonce `<appli>-<version>-image.json`, client du service (jeton relu à chaque
    appel, adresse `http://hôte[:port]` seulement) ;
  - page **Mises à jour** : ligne « Installation », bouton « Mettre à jour vers X » (Docker + service actif +
    empreinte annoncée ; administrateur, mot de passe redemandé pour un compte local), carte « Service de mise à
    jour », suivi de l'opération, commande `helm upgrade` en Kubernetes ; `GET /api/v1/updates/service`,
    `POST /api/v1/updates/apply` (audit `update.apply`, refus compris) ; démonstration
    `web/charte/acces-exemple.html?maj=…` ;
  - revue de sécurité par 3 experts (`docs/securite/ksocle-maj-0.1.0.md`) et corrections : proxy maison qui lit
    requête et corps (à la place d'un proxy qui ne filtre que les chemins), images et actions épinglées par empreinte,
    attestation de provenance, aucun cache de construction, dépendances de test par empreinte, reprise d'une mise à
    jour coupée (`operation.json`), conteneurs `compose run` exclus, retour arrière sur toute erreur, serveur borné
    (délais, connexions, en-têtes), client sans redirection ni proxy HTTP, annonce lue en https borné ; tests de
    non-régression `tests/test_ksocle_maj_revue.py` ;
  - tests : `tests/test_ksocle_maj.py` (Docker simulé), `tests/test_conteneur.py`, `tests/test_maj_page.py`
    (navigateur) ; doc : `docs/integration.md` (« Mise à jour en Docker : ksocle-maj », sources citées),
    `docs/admin.md`.
- Bouton **Setup** au premier login et assistant de configuration de l'appliance (idée validée le 2026-12-26) :
  - `ksocle.assistant` (profils local et client) : étapes communes (réseau, heure/NTP, DNS, accès et TOTP,
    sauvegarde de l'appli, syslog, alertes e-mail, mises à jour) + étapes propres à l'appli, pastille « 3/7 »
    (faites / total), reprise sur l'étape laissée, étape facultative « Pas besoin », vérification automatique de
    l'état réel (`verifier`), « À refaire », fin datée ; état dans un fichier JSON (0600, écriture atomique) ou dans
    `socle_reglages` ;
  - `web/socle/setup.js` + `setup.css` (autonomes, pour toute appli qui charge la charte) : bouton de la barre du
    haut à halo doux qui respire (2,4 s), coupé par `prefers-reduced-motion` (pastille fixe), atteignable au clavier,
    `aria-label` FR/EN, caché quand toutes les étapes sont faites ; assistant dans le cadre `.wiz` de l'assistant de
    premier démarrage, étapes cliquables, chaque étape affiche la vraie page de l'appli qui la configure ; exemple
    `web/charte/setup-exemple.html` ; captures `tools/captures-setup.py` ;
  - `ksocle.admin` : `GET` / `PUT /api/v1/setup/progress` (administrateur, audit `setup.progress`), étapes par défaut
    Accès et TOTP / Sauvegarde de l'appli / Alertes e-mail / Mises à jour (sauvegarde et alertes cochées d'office
    quand elles sont actives), `socle.etapes_assistant([...])` pour les étapes de l'appli ; écran `#/setup`, entrée
    « Assistant de configuration » du menu Administration, bouton posé avant le menu utilisateur par `chargerMaj()`.
- Page **Accès & sécurité** : un onglet par fonction (demande du 2026-12-27 : « faire un onglet par fonctions c'est trop
  dense ») — Comptes locaux, Double authentification, Keycloak, Active Directory, Jetons d'API, Sessions et mots de
  passe —, chacun avec une phrase qui dit à quoi il sert et un état dans son titre (nombre de comptes, « 1/3 » comptes
  protégés par TOTP, point actif / inactif, nombre de jetons) ; rôles ARIA `tablist` / `tab` / `tabpanel`, flèches
  gauche / droite, Début / Fin ; onglet gardé dans l'adresse (`#/access?onglet=totp`, `history.replaceState`) : un
  lien ou un rechargement rouvre le même onglet, un onglet inconnu ramène au premier ; dans l'assistant de
  configuration, la page intégrée ne touche pas l'adresse et l'étape peut viser un onglet (route
  `#/access?onglet=totp`, désormais admise par `ksocle.assistant`).
- Fonctions d'accès choisies par l'appli : `Appli.acces` (`comptes`, `totp`, `oidc`, `ad`, `jetons`, `sessions` ;
  comptes et sessions toujours là ; défaut : toutes), `window.SOCLE.acces` pour restreindre côté page. Une fonction non
  proposée n'a pas d'onglet, ni de case TOTP, ni de section dans Mon compte ou dans l'assistant de premier démarrage,
  et l'API la refuse (404 `acces.fonction_absente` ; réglage Keycloak / AD d'avant gardé mais inactif ; jeton existant
  refusé). `GET /api/v1/access` renvoie `fonctions` et `regles` (inactivité, durée maximale, longueur et hachage des
  mots de passe, essais refusés), `GET /api/v1/setup/status` renvoie `access_methods`, `GET /api/v1/me` renvoie
  `totp_propose`.
- « Fermer toutes les sessions » (onglet Sessions et mots de passe) : `POST /api/v1/access/sessions/close`
  (administrateur, ré-authentification du compte local, audit `sessions.close_all`) : toutes les sessions ouvertes
  deviennent invalides, celle de l'appelant est rouverte aussitôt.
- Groupe **Infrastructure** dans le menu de gauche : `socleNavInfra()` ; exemple `web/charte/acces-exemple.html`
  (vrais écrans du socle, données simulées), contrôle au navigateur et captures `tools/captures-acces.py`.
- **Connexion OIDC standard** (2026-12-27, idée `docs/idee-ksocle-oidc-standard-2026-12-27.md` du workspace) :
  l'onglet « Keycloak » devient « OIDC » ; choix du fournisseur (Keycloak, Microsoft Entra ID, authentik, Authelia,
  Pocket ID, Zitadel, Okta, Google, Dex, autre OIDC standard) qui préremplit l'émetteur (modèle à compléter, refusé
  tel quel), les portées et les claims, sources officielles dans `docs/admin.md` ; claims par chemin imbriqué
  (`realm_access.roles`, `resource_access.{client_id}.roles`), valeur tableau / chaîne / objet, claim du nom réglable ;
  groupes par identifiant avec libellé facultatif ; client confidentiel ou public (PKCE seul), `client_secret_basic` /
  `client_secret_post` ; bouton « Tester la connexion » : vrai aller-retour (`prompt=login`) sans ouvrir de session,
  claims reçus affichés avec les valeurs de liaison masquées, groupes reçus ajoutables à un rôle d'un clic ; bloc
  « À déclarer chez <fournisseur> » adapté ; écran de connexion avec le formulaire en haut
  (focus clavier sur l'identifiant), séparateur « ou », puis le bouton « Se connecter avec <fournisseur> » en
  dessous ; étape « Connexion OIDC » de l'assistant de
  configuration et section de l'assistant de premier démarrage ; `ksocle/admin/oidc.py`, `tests/test_oidc.py`,
  `tests/test_oidc_page.py`, captures `tools/captures-oidc.py`. Guide pour les applis : `docs/integration.md`.

- **Page Administration › Sécurité** (2026-12-27, idée `docs/idee-ksocle-securite-cve-2026-12-27.md` du workspace) :
  CVE des paquets embarqués — paquets Debian du système (dpkg), dépendances Python de l'appli, SBOM CycloneDX livré
  par l'appli (`Appli.sbom` / `<APPLI>_SBOM` : crates Rust, npm…) — comparés à la base du Debian Security Tracker
  (téléchargée en entier, lue en flux, comparée sur place avec l'algorithme de dpkg) et à OSV.dev (requête par lots :
  écosystème, nom et version seulement) ; liste triée par sévérité (critique, haute, moyenne, basse, non évaluée),
  version installée et corrigée, statut (correctif publié → page Mises à jour, correctif pas encore publié, non
  concerné par le VEX de l'appli — CycloneDX ou OpenVEX, `Appli.vex` / `<APPLI>_VEX` — avec sa justification), lien
  vers la fiche, filtres et recherche, résumé à compteurs, date de la dernière vérification ; contrôle au démarrage
  puis quotidien (`socle.securite.boucle()`) et « Vérifier maintenant » ; **accès réseau désactivé tant qu'un
  administrateur n'a pas donné son accord**, adresses des bases réglables, mode hors ligne (import du JSON Debian ou
  d'un export OSV `all.zip`) ; nouvelle CVE critique ou haute → problème de la page Alertes (e-mail si réglé), audit
  `security.new_cve`, journal et syslog ; section Durcissement (socle immuable, dm-verity, Secure Boot, TLS, ports en
  écoute) par le crochet `socle.securite.durcissement`, ce que le socle sait lire seul, sinon « non fourni ».
  Sévérité : libellé de la base, sinon CVSS v3.x, à défaut CVSS v4.0 ; CVE Debian scorées par leur fiche
  `DEBIAN-CVE-…` d'OSV (nom et version source seulement), le tracker n'ayant pas de CVSS.
  `ksocle/cve.py` (deux profils), `ksocle/cvss4.py` (score CVSS v4.0, portage du calculateur de référence FIRST /
  Red Hat), `ksocle/admin/securite.py`, routes `/api/v1/security*`, `tests/test_cve.py`, `tests/test_securite.py`,
  `tests/test_securite_page.py`, captures `tools/captures-securite.py`. Guide pour les applis : `docs/integration.md`.
- **`tools/scan-cve-sbom.py`** : scan CVE du SBOM d'une version pour la chaîne de publication (Debian + OSV, VEX,
  rapports JSON et Markdown à joindre à la release) ; code 1 au-delà du seuil (défaut : haute) hors « non concerné »,
  et pour toute faille non évaluée dont le correctif est publié (`--inconnue ignore`), failles sans correctif
  bloquantes sauf `--sans-correctif ignore` ; code 2 en cas d'erreur ou d'analyse incomplète (SBOM vide, système non
  couvert, VEX sans cible, Debian absente de la base, export OSV incomplet, adresse non https).
- **Menu d'aide** ouvert depuis le logo et le nom de l'appli, en haut à gauche de la barre du haut, suivis d'un
  chevron (demande du 2026-12-27) : **Site web de <appli>**, **Prérequis**, **Documentation**, **Base de
  connaissances** (EN : *<app> website*, *Requirements*, *Documentation*, *Knowledge base*), chacune avec son icône et
  l'indication « ouvre un nouvel onglet », liens `target="_blank" rel="noopener noreferrer"` ; ouverture au survol
  (délai d'intention, fermeture retardée à la sortie), au clic, au toucher et au clavier (Entrée / Espace / flèche
  bas, flèches, Début / Fin, première lettre, Échap qui rend le focus au bouton, Tab qui ferme), clic dehors qui
  ferme ; motif ARIA bouton de menu ; menu déroulant au thème clair ou sombre, FR / EN, texte ≥ 12 px, contraste AA,
  animation coupée par `prefers-reduced-motion`, cibles plus hautes au toucher. Adresses par défaut : pages de
  l'appli sur le site produit (`<base>/<langue>/…`) ;
  - `ksocle.aide` (deux profils) : `liens_aide`, `liens_aide_langues`, `masquer`, https seulement, gabarits
    `{langue}` / `{appli}`, refus clair (`ErreurAide`) ;
  - `ksocle.admin` : `Appli.aide_base` (`<APPLI>_AIDE_BASE`), `Appli.aide` (surcharges, `None` = entrée masquée),
    `<APPLI>_AIDE_MASQUER`, réglage refusé au démarrage ; clé publique `aide` (`fr` / `en`) dans
    `GET /api/v1/auth/methods` et `GET /api/v1/about` ;
  - `web/socle/aide.js` + `aide.css` (autonomes : `KAide.monter`, `maj`, `detruire`, montage déclaratif
    `data-ks-aide`) ; `socle.js` monte le menu seul sur `.topbar .brand` avec les adresses de
    `/api/v1/auth/methods`, `window.SOCLE.aide` pour surcharger côté page ; exemples `web/charte/acces-exemple.html`
    (`?aide=serveur`), `setup-exemple.html`, `exemple.html` ; `tests/test_aide.py`, `tests/test_aide_page.py`,
    captures `tools/captures-aide.py`. Guide : `docs/integration.md`, « Menu d'aide ».

### Modifié
- Barre du haut : le lien `a.brand` (logo + nom, retour à l'accueil) devient le bouton du menu d'aide
  (`button.brand.ks-aide-btn`, même visuel, suivi d'un chevron) ; l'accueil reste la première entrée du menu de
  gauche. Les applis qui servent `socle/socle.js` chargent `socle/aide.css` et `socle/aide.js` **avant** lui ; un
  sélecteur qui visait `.topbar a.brand` vise `.topbar .brand`.
- Écran de connexion avec OIDC actif (correction du 2026-12-28 : « bouton oidc en dessous pas en dessus ») : le
  bouton « Se connecter avec <fournisseur> » passe **sous** le formulaire identifiant / mot de passe, après le
  séparateur « ou » ; le focus clavier va au champ identifiant. Sans OIDC, écran inchangé.
- La frise de l'assistant de premier démarrage vient de `KSetup.htmlFrise` (même rendu) : les applis qui servent
  `socle/socle.js` chargent désormais `socle/setup.js` **avant** lui, et `socle/setup.css`.
- L'entrée **Ports** quitte le groupe Administration pour le groupe **Infrastructure** du menu de gauche (demande du
  2026-12-27) ; `socleNavAdmin()` rend maintenant Infrastructure puis Administration, adresse `#/ports` inchangée.
  Appli qui a déjà sa propre section Infrastructure : `socleNavAdmin({ infra: false })` et
  `socleNavInfra({ titre: false })` placé sous son titre.
- Page Accès & sécurité : le bloc « Méthodes d'accès » du haut disparaît (l'état de chaque méthode est dans le titre de
  son onglet) ; la réinitialisation du TOTP passe dans l'onglet Double authentification ; l'état du portail SSO
  (passerelle) dans l'onglet Sessions et mots de passe.
- Réglage OIDC d'avant (« Keycloak ») relu sans perte : fournisseur Keycloak, client confidentiel (`oidc_migrer`).
  Activer l'OIDC exige désormais l'URL publique de l'appli (`acces.oidc_url_publique`). Hors Keycloak, un groupe
  `/parent/x` ne correspond plus à `x` (chemin complet) ; `email` n'est une valeur de groupe que si `email_verified`
  vaut `true`. Le cookie de session ne garde que les groupes qui donnent un rôle.

### Corrigé
- Bloc « À déclarer dans le client Keycloak » (Accès & sécurité › Keycloak) sans style dans ksocle : seules kyslog et kisk le stylaient. Style repris dans `web/socle/socle.css` (`.a-declarer`, `.ad-titre`, `.ad-ligne`, `.ad-aide`, une colonne sous 720 px) (2026-12-27).
- Échange du code OIDC refusé par le fournisseur : erreur 500 (`TypeError` dans `Refus`, paramètre `code` en double)
  au lieu du message « échange refusé » ; paramètre renommé `http`.
- Barre d'onglets d'Administration › Accès & sécurité (et de la page Sécurité) coupée à 1280 px : le dernier onglet,
  « Sessions et mots de passe », touchait le bord de la zone de contenu, le gras de l'onglet choisi décalait tous les
  autres, et la barre passait sur deux lignes à 1024 px. Désormais une seule ligne qui défile à l'horizontale quand la
  place manque, fondu du côté où des onglets sont cachés, onglet choisi (clic, flèches, Début / Fin, adresse
  `#/access?onglet=…`) ramené entièrement dans la vue, focus visible, largeur du libellé en gras réservée (aucun
  décalage) ; ligne de base dessinée en ombre interne pour que rien ne soit rogné. Test au navigateur
  `tests/test_onglets_largeur.py` (1280 et 1024 px, clair / sombre, français / anglais) (2026-12-28).

### Sécurité
- **Lectures bornées des clients HTTP du socle** (2026-12-28, constat KF-SYS-03 de la revue konfora 0.1.0) : OIDC
  (découverte, JWKS, jeton, UserInfo), mises à jour (release GitHub / GitLab / JSON, annonce de l'image) et autorité
  OAuth des alertes e-mail lisaient toute la réponse et httpx la décompressait (gzip, zstd…) avant le moindre
  contrôle de taille : une source compromise ou usurpée pouvait remplir la mémoire. Désormais aucune compression
  demandée, réponse compressée refusée sans être décodée, octets reçus comptés en flux (OIDC et alertes 1 Mio,
  release 4 Mio, annonce 64 Kio), durée bornée ; module commun `ksocle/admin/lecture.py` ; un test par endroit
  (`tests/test_lectures_bornees.py`, CVE compris : OSV et base Debian déjà bornés, vérifiés).
- **Ré-authentification OIDC** (2026-12-28, constat KF-APP-04 de la revue konfora 0.1.0) : une appli peut exiger une
  nouvelle connexion chez le fournisseur avant un geste sensible d'un compte OIDC : `POST /api/v1/auth/reauth/oidc`
  (URL `prompt=login` + `max_age=0`, fenêtre à part, aucune session ouverte au retour), même compte et `auth_time`
  postérieur à la demande exigés, preuve à usage unique gardée 5 min pour la seule session qui l'a demandée,
  `GET /api/v1/auth/reauth/oidc` (état), `Acces.oidc_reauth_consommer()` ; audit `auth.reauth` ; doc
  `docs/admin.md` ; tests `tests/test_oidc_reauth.py`.
- `.kbak` : coût de la dérivation de clé relevé, scrypt N=2^18 r=8 p=1 (256 Mio, au-dessus du minimum OWASP
  N=2^17) au lieu de N=2^15 (constat de la revue de kertivo) ; lecture des fichiers N=2^15 gardée (paramètres lus
  dans l'en-tête, jeux admis contrôlés avant la dérivation) ; Argon2id écarté (absent de `cryptography` 43 de
  Debian 13). Une implémentation de référence antérieure (kyslog 1.6.2) refuse les fichiers neufs : relire avec
  ksocle 0.5.0.
- `ksocle.cve.sans_controle` retire aussi les contrôles C1 (dont U+009B), les formats invisibles et les contrôles
  bidirectionnels ; `contexte_tls()` prend les autorités compilées du système, pas `SSL_CERT_FILE` / `SSL_CERT_DIR`.
- Revue de la page Sécurité par trois experts (application et API, chaîne de construction et données externes,
  attaquant), 2026-12-28, corrections vérifiées par des tests de régression (`tests/test_cve.py`,
  `tests/test_securite.py`) :
  - le seuil de l'outil laissait passer toutes les CVE Debian (sans CVSS) : scores CVSS par OSV, CVSS v4.0 calculé,
    faille non évaluée avec correctif publié bloquante ; analyses incomplètes en code 2 au lieu d'un faux « OK » ;
  - un VEX dont la cible ne se résolvait pas (BOM-Link, image OCI) masquait la CVE sur **tous** les paquets : cible
    obligatoire, BOM-Link et sous-composants résolus, « not_affected » sans justification écarté et signalé ;
  - base Debian coupée ou piégée : vérifiée avant de remplacer la précédente (gzip complet, structure, longueur
    annoncée), durée totale bornée ; Debian absente de la base signalée ;
  - données externes mal typées (fiche OSV, base, zip à CRC faux, JSON très imbriqué) : normalisées ou converties en
    erreur affichée ; contrôle en échec signalé (résultat précédent + erreur + alerte) au lieu d'un résultat figé ;
  - identifiants avec saut de ligne (journal, syslog forgés, e-mail d'alerte perdu) : filtrés, caractères de contrôle
    retirés ; une alerte qui lève n'arrête plus les suivantes (`alertes.py`) ;
  - adresses des bases : https seulement, sans identifiants ni paramètres, jamais une adresse locale (SSRF) ;
    User-Agent neutre ;
  - « Vérifier maintenant » limité à un contrôle manuel toutes les 5 minutes ; import sous verrou, fichier
    temporaire unique ; lecture en flux linéaire, plafonds de l'import OSV (zip 512 Mio, JSON 64 Mio) ; doublons
    d'identifiants OSV ignorés ;
  - durcissement : `systemd.verity=no` n'est plus « actif », `127.0.0.0/8` et `::ffff:127.x` comptés locaux ;
    rapport Markdown neutralisé.
- Journal d'accès d'uvicorn : le `code` OIDC à usage unique et le `state` de l'URL de retour (`/auth/callback`)
  n'y sont plus écrits — filtre `ksocle/admin/journal.py` posé par `socle.installer` (`code`, `state`,
  `session_state`, `id_token`, `access_token`, `refresh_token` → `***`), test de régression dans
  `tests/test_securite.py`.
- Revue de la connexion OIDC par trois experts (protocole, application web, système), 2026-12-27, corrections
  vérifiées par des tests de régression dans `tests/test_oidc.py` :
  - `state` lié au navigateur par le cookie `<cookie>_oidc` (SameSite=Lax) : un lien de retour forgé est refusé
    (login CSRF) ;
  - redirect URI jamais tirée des en-têtes `Host` / `X-Forwarded-Host` pour un nouveau réglage (URL publique
    obligatoire) ;
  - correspondance des groupes sans découpage du chemin hors Keycloak, NFKC + casefold, e-mail vérifié seulement ;
  - `azp` vérifié dès qu'il est présent, `iss` du retour exigé s'il est annoncé, clés JWKS filtrées par type et usage,
    JWKS mal formé sans erreur 500 ;
  - réponses du fournisseur lues en flux (1 Mio, durée bornée), émetteur et points d'entrée `https` revérifiés à
    chaque usage, échec de découverte gardé 60 s, 20 connexions en cours par adresse IP ;
  - secret validé avant toute écriture (un refus ne l'efface plus), effacé au passage en client public ; audit qui
    masque toute clé ressemblant à un secret, à tout niveau ; retour `?error=` réduit aux codes normalisés.
  - Restent (documentés) : uvicorn journalise la ligne de requête de `/auth/callback` (code à usage unique, inutile
    sans PKCE ni cookie de liaison) ; `private_key_jwt` non proposé ; dépassement des groupes Entra (> 200) refusé
    avec un message plutôt que résolu par Microsoft Graph.

## 0.4.1 — 2026-12-27

### Sécurité
- `ksocle.kbak` : taille décompressée d'une archive plafonnée (bombe zstd : 17 Kio devenaient 512 Mio en mémoire ou
  dans `/tmp`, tmpfs en RAM sur les appliances immuables ; revue de kstore 1.9.0, N1-2). La décompression se fait en
  flux et s'arrête dès que la sortie dépasse la limite : paramètre `limite` (octets) de `ouvrir`, `apercu`,
  `restaurer`, `ouvrir_octets`, `extraire_archive`, sinon `KBAK_MAX_DECOMPRESSE`, sinon 8 Gio ; jamais plus de la
  moitié de la place libre du dossier de travail. Refus `trop_gros` (HTTP 413, message FR / EN, aussi dans le socle
  d'administration), fichier partiel supprimé, rien d'appliqué. Module `zstandard` et commande `zstd`.
- `ksocle.kbak` : seuls les paramètres scrypt de la norme (log_n 15, r 8, p 1, entiers) sont admis, vérifiés avant
  toute dérivation (l'en-tête n'est authentifié qu'après : 20 / 7 / 4 coûtait 17 s et 921 Mio par aperçu, 20 / 8 / 1
  levait `ValueError` ; N1-1).
- `ksocle.acces` : code TOTP ou d'enrôlement en chiffres non ASCII refusé proprement au lieu de lever `TypeError`
  (N1-4).

### Corrigé
- `ksocle.kbak` : archive mal formée qui fait échouer l'écriture (nom trop long…) → refus « intégrité » lisible, sans
  chemin local, au lieu d'une `OSError` brute (N1-3).
- Tests : `tests/test_kbak_bornes.py` (bombe refusée par le module et par la commande, en flux, en mémoire, par la
  variable d'environnement, par la place libre, avant restauration ; paramètres scrypt hors norme refusés en moins
  d'une seconde sans dérivation ; nom trop long ; chiffres non ASCII).

## 0.4.0 — 2026-12-27

### Ajouté
- `ksocle.cache` : `installer_cache(app)` (middleware ASGI pur `CacheRevalidation`) pose `Cache-Control: no-cache`
  sur `/static/*` et la page d'entrée. `StaticFiles` n'envoyait que `ETag` / `Last-Modified` : après une mise à jour,
  le navigateur pouvait garder en cache heuristique un ancien script de page et le faire tourner avec les nouvelles
  données de l'API (constaté sur la page Ports de kastel : `rows is undefined`). Le navigateur revalide désormais
  chaque fichier (304 sans corps s'il n'a pas changé). Un `Cache-Control` déjà posé par une route est conservé ; 304,
  API et websockets vérifiés par `tests/test_cache.py`.

### Modifié
- Palette des schémas Ports harmonisée avec la charte commune : en sombre, toile `#17242b`, boîtes `#21333b`,
  traits `#485764`, texte `#e9ecef` / `#acbac3`, accent bleu `#4aaed9`, orange `#ff8c11`, vert `#62a420`, rose
  `#db4081`, violet éclairci `#8b8fe0` ; en clair, mêmes teintes au thème clair de la charte commune. Contraste AA
  du texte et 3:1 des traits et icônes contrôlés par `tests/test_ports_palette.py`.

### Corrigé
- Badge « optionnel » et pastille de légende des pages Ports à 12 px (11,5 px auparavant).

## 0.3.0 — 2026-12-26

### Ajouté
- « À propos » du socle d'administration (`ksocle.admin`, applis en conteneur) : version de la bibliothèque commune et
  lien vers son dépôt (`a_propos()` rend `ksocle` et `url_ksocle`, ligne « Bibliothèque commune » / « Shared library »
  dans `web/socle/socle.js`), comme dans les appliances. Test `test_a_propos_du_socle_porte_la_version_de_ksocle`.
- `tools/qualite-debian.py` : SBOM CycloneDX et pip-audit des dépendances Python d'une appliance venues des paquets
  Debian 13.

## 0.2.2 — 2026-12-26

### Corrigé
- `kbak.sauvegarder` n'écrase plus un fichier existant de la même seconde : la copie de l'état courant faite juste
  avant une restauration portait le même nom que la sauvegarde qu'on venait de créer et la remplaçait (constaté sur
  kigrate, même chemin dans kbmc et kassette). Le nom prend la seconde libre suivante. Test
  `test_sauvegarder_n_ecrase_jamais_un_fichier_de_la_meme_seconde`.

## 0.2.1 — 2026-12-26

### Corrigé
- `docs/charte.md` : référence visuelle décrite sans chemin interne (0.2.0 n'a pas été publiée sur GitHub).

## 0.2.0 — 2026-12-26

### Ajouté
- **Charte graphique commune** (thèmes sombre et clair) : `ksocle/web/charte/charte.css`,
  générée depuis la feuille de kyslog par `tools/extraire-charte.py` (règles propres à kyslog écartées, logo porté à
  12 px) ; page `ksocle/web/charte/exemple.html` (disposition commune et composants) ; règles d'usage dans
  `docs/charte.md`.
- `tests/test_charte.py` : aucun texte sous 12 px, contraste WCAG AA (≥ 4,5:1) des textes sur les surfaces dans les
  deux thèmes, composants présents.

## 0.1.2 — 2026-12-26

- `ksocle.appbackup` expose tous les noms publics de la référence kbmc 0.4.2 (`NOM_RE`, `HOTE_RE`, `SEGMENT_RE`,
  `UTIL_RE`, `DOMAINE_RE`, `chiffrer_flux`) : kassette et kigrate les utilisent ; test qui le garantit.

## 0.1.1 — 2026-12-26

- Intégration dans les applis : copie figée extraite du wheel dans `<paquet de l'appli>/_vendor/` (au lieu d'un
  wheel à installer), placée en tête de `sys.path` par le paquet de l'appli : même code en test, dans l'OVA / ISO,
  dans l'archive de mise à jour (acceptée par les installeurs déjà déployés) et dans l'image de conteneur.
- `ksocle.integrite()` : contrôle de chaque fichier de la copie par le RECORD du wheel (fichier modifié ou ajouté =
  écart) ; `tools/integrer.py --verifier`.

## 0.1.0 — 2026-12-26

Première version : le code commun recopié dans les applis est réuni en une bibliothèque.

- `ksocle.kbak` : format `.kbak` v1 repris de la référence kbmc 0.4.2 (`kbmc/appbackup.py`, identique dans kassette
  0.3.0 et kigrate 0.3.1), en flux ; API par étapes de kyslog 1.6.2 (`ecrire_archive`, `chiffrer`, `dechiffrer`,
  `extraire_archive`) et API en mémoire de kstore-vcenter 1.1.7 (`creer_octets`, `ouvrir_octets`) ; bornes des
  paramètres scrypt à la lecture (en-tête forgé refusé avant tout calcul coûteux).
- `ksocle.destinations` : SMB / NFS / SFTP de kbmc 0.4.2, avec les corrections qui n'existaient que dans une
  version : destination sans réponse = erreur lisible en temps borné (kastel 0.4.0, étendu à NFS et aux deux
  moteurs), chemin SFTP absolu, uid/gid NFS (kstore-vcenter), mot de passe SMB refusé = erreur `auth` distincte ;
  moteur `python` (smbprotocol, paramiko avec empreinte d'hôte épinglée) repris du socle kyslog ; dossier local.
- `ksocle.acces`, `ksocle.maj`, `ksocle.apropos` : TOTP / QR / enrôlement, mises à jour, À propos (kbmc, kastel,
  kstore-vcenter, kyslog).
- `ksocle.ports` + `web/ports-view.js` : composant Ports v2 (`docs/ports-uniformes/` du workspace).
- `ksocle.admin` + `web/socle/` : socle d'administration de kyslog 1.6.2 (kisk, automation), `kbak` et
  `destinations` réécrits en adaptateurs du cœur.
- Tests : lecture croisée des fichiers de kbmc 0.4.2, kyslog 1.6.2, kastel 0.4.0, kstore-vcenter 1.1.7 et kstore
  1.7.8 ; références figées kbmc et kyslog qui lisent les fichiers de ksocle ; essai réel SMB / NFS / SFTP.
- Outils : wheel reproductible (`tools/construire-wheel.py`), intégration dans une appli (`tools/integrer.py`).

> 2026-12-27 — GitHub : le commit public de la 0.4.0 (021b2b3) portait une adresse du lab ; remplacé par af65881
> (Gregory Roche, adresse noreply) et tag v0.4.0 déplacé dessus par push `--force-with-lease`, à la demande du mainteneur.
> Code identique, release v0.4.0 inchangée (2 fichiers).
