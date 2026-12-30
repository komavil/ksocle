# ksocle-immuable-app, module `ksocle.appliance` : le moteur commun des appliances à deux images

`ksocle.appliance` porte tout ce qu'une appliance fait de la même façon quelle que soit l'appli : configuration signée,
premier démarrage, console d'administration, moteur root et sa page « Système immuable », voies de mise en service,
certificat, bannière, mot de passe de l'appliance, coupure sur faille, copie de la configuration vers la destination de
sauvegarde. L'appli **déclare** ce qui lui est propre ; elle ne recopie rien (`ksocle.appliance.controle` refuse toute copie).

Le socle (`socle.py`, image du système) garde les versions signées, compare et alerte. Ce module fait le lien entre le socle
et l'appli.

## Règles de la configuration

| Règle | Où |
|---|---|
| Un démarrage n'enregistre rien, sauf la première mise en service. | `premier` |
| « Aucune version » (première mise en service) et « illisible » sont deux états. Illisible : version valable précédente ; aucune valable : alerte rouge, aucun enregistrement, propriétés de déploiement ignorées. | `cycle.signee()` |
| Exception : clé de signature absente **et** aucun état de premier démarrage = disque de données neuf = première mise en service. | `cycle.signee()` |
| Tout changement fait par une personne enregistre une version signée, puis l'applique. Échec de l'application : dit à l'écran, la version reste, l'écart est signalé. | `cycle.changer()` |
| Revenir à une version, même la version courante, l'applique s'il y a un écart avec les réglages en service. | `cycle.retour()` |
| Le socle relit les réglages **réels** (fichiers du système, jamais l'interface) 30 s après le démarrage, toutes les 5 min et à l'arrêt, service arrêté ou non. | `cycle.reelle()` |
| Un écart n'est jamais corrigé seul : une personne garde les réglages en service ou remet la version signée. | page, `config_garder`, `config_remettre` |
| Exporter, appliquer, redémarrer, exporter rend le même texte, à l'octet. | essai commun |

Produits dont ces règles viennent :

- Junos : versions numérotées, configuration de secours chargée si l'active est abîmée, avec un message et une bannière de
  mode de reprise — <https://www.juniper.net/documentation/us/en/software/junos/junos-install-upgrade/topics/topic-map/rescue-and-recovery-config-file.html>,
  <https://www.juniper.net/documentation/us/en/software/junos/cli/topics/topic-map/junos-rescue-configuration.html>.
- ESXi : changements repris du système réel vers le disque de démarrage toutes les heures et à l'arrêt —
  <https://knowledge.broadcom.com/external/article/342062/locally-restoring-an-esxi-configuration.html>.
- Arista EOS : configuration en service et configuration de démarrage distinctes ; ce qui n'est pas enregistré est perdu au
  redémarrage — <https://www.arista.com/en/um-eos/eos-configuration-files>. Ici, l'écart est signalé avant.
- FortiOS : une révision par session d'administration, sauvegarde vers un serveur distant —
  <https://docs.fortinet.com/document/fortigate/8.0.0/best-practices/699547/configuration-revisions-automatically-saved-after-logout>.

## Déclaration de l'appli

Un seul fichier, `appliance/<appli>_socle/__init__.py` :

```python
from ksocle.appliance import Travail, declarer

declarer(
    nom='exemple', uid=973, depot='organisation/exemple',
    travaux={'sauvegarde': Travail('sauvegarde en cours', 'backup in progress', 6 * 3600)},
)
```

| Champ | Défaut | Rôle |
|---|---|---|
| `nom`, `uid`, `depot` | obligatoires | nom de l'appli, compte du service (uid = gid fixes ; `0` = service root, à réserver à une appli qui pilote du matériel), dépôt des mises à jour |
| `paquet`, `entree` | `app`, `main` | paquet Python du service, dans `/usr/lib/<appli>`, et son module : `<paquet>.<entree>:app`, `<paquet>/_vendor` |
| `port_https` | `8443` | port où le service écoute ; `443` : servi en direct, sans redirection (appli qui sert aussi 443 sur d'autres adresses), avec `CAP_NET_BIND_SERVICE` dans `assouplir` |
| `redirections` | `{('tcp', 443): port_https}` | port public → port du service |
| `sante` | `/api/v1/health` | route de santé |
| `module_ctl` | `<paquet>.ctl` | commandes de secours, lancées sous le compte du service |
| `var_donnees` | `<APPLI>_DONNEES` | variable du dossier de données |
| `travaux` | `{}` | `{nom: Travail(fr, en, duree)}` ; `duree` en secondes, `None` = jamais tenu pour bloqué |
| `reports_max` | `12` | essais (10 min) pendant lesquels un travail retarde le nettoyage planifié |
| `env(adresse, langue, secret)` | rien | variables propres dans l'environnement du service |
| `banniere(adresse)` | rien | lignes propres de la bannière |
| `actions`, `op(action, args, confirmer)` | aucune | actions propres de la page ; `None` = action commune |
| `ctl(cmd, args)` | aucune | commandes de console propres ; `None` = inconnue |
| `coupure_garder` | `()` | canaux machine servis sur le port de l'interface : ils restent ouverts pendant une coupure (le port n'est alors pas fermé, l'appli refuse elle-même l'administration) |
| `tables_reglages` | `()` | tables de réglages propres (`fichier.sqlite:table` ou `fichier.db:table`), vidées avec celles de ksocle quand l'administrateur réinitialise les réglages ; inutile si tout est dans `socle_reglages` |
| `occupe(complet)` | rien | (en cours, bloqués), deux listes de `(fr, en)`. En cours : ce qu'aucun redémarrage planifié, aucune bascule ni mise en service ne doit couper, sans limite d'essais ; en panne = occupé ; seul le redémarrage complet confirmé passe outre. Bloqués : dits, plus attendus. `complet` : la machine redémarre vraiment |
| `assouplir` | `{}` | `{propriété systemd: (valeur, raison)}` : écarts de l'unité du service, écrits dans l'unité avec leur raison ; un essai commun refuse tout écart non déclaré |
| `format` | `FormatJson(nom)` | **fabrique** sans argument qui rend le format de la configuration signée (`format=lambda: MonFormat()`) ; importer `Format` dans la fabrique, pas en tête de la déclaration |
| `appelants` | `{}` | `{uid: {actions}}` : autre compte qui parle au moteur root. Actions de `actions` (ou `apropos`), alors retirées au service ; refus journalisé pour le reste. Socket et copie de la pause dans `/run/<appli>-socle-<uid>/` (`socle.sock`, `pause.json`, root:`<uid>`) : ce compte n'entre jamais dans le groupe du service, qui lit la clé TLS |
| `unites`, `sante_plus()` | rien | autres unités exigées actives, contrôle propre qui lève si malade (30 s au plus) : santé après démarrage et avant une bascule |
| `premier(config, etat)` | rien | à chaque démarrage, disque de données prêt, avant les services ; une exception empêche leur départ |
| `services(config, relancer)` | rien | écrit l'environnement des autres services, relance ceux qui ont changé si `relancer` (faux au démarrage) ; rend « relancer aussi le service principal » |
| `deploiement(propriétés, adresse)` | rien | une fois, à la première mise en service, après `services` ; repris si la machine a été coupée avant ; échec = alerte `<appli>-premier`, démarrage non bloqué |
| `setup_plus` | `()` | réglages propres du fichier de setup : `{'cle', 'motif', 'secret'}` |
| `unite_propre` | `False` | service root seulement : `appliance/systemd/<appli>.service` est celle de l'appli, `ksocle` fabrique les autres |

`declaration()` rend la déclaration ; importer `moteur` sans déclaration lève `ErreurDeclaration`.

## Format de la configuration

`FormatJson` : `{"format": "<appli>-config", "version": 1, "identite": …, "syslog": …, "langue": …}`. Une appli dont la
configuration est autre chose fournit une classe `Format` ; le reste du cycle ne change pas.

| Méthode | Contrat |
|---|---|
| `defaut() -> dict` | configuration d'une machine neuve |
| `lire(octets) -> dict` | texte signé → configuration validée ; `ValueError` |
| `valider(d) -> dict` | validée et normalisée ; `ValueError` à la première valeur refusée |
| `texte(d) -> str` | sérialisation unique : même configuration = mêmes octets |
| `identite(d)`, `avec_identite(d, identite)` | identité neutre du socle lue ou remplacée (console) |
| `langue(d)` | `fr` ou `en` |
| `depuis_proprietes(p, strict)` | propriétés de déploiement ou fichier de setup → configuration ; `None` sans propriété |
| `modifier(d, modif)` | modification demandée par une personne → configuration ; `ValueError` |
| `reels(signee) -> dict` | réglages lus dans le système, service arrêté ou non, 30 s au plus ; lève plutôt que de rendre un réglage incomplet. `signee` ne sert qu'à l'ordre et aux valeurs sans effet sur le système |
| `ecrire(d) -> dict` | fichiers du système, avant le réseau, sans relancer de service ; `reseau_change` dans la réponse |
| `appliquer(d) -> dict` | à chaud ; lève si un réglage n'est pas appliqué |
| `diff(a, b) -> list` | `[{cle, actuel, version}]` |
| `REVENIR`, `revenir(courante, ancienne) -> dict` | retour à une ancienne version (page, menu de démarrage, destination de sauvegarde). Défaut : `identite`, `syslog`, `langue` reviennent, le reste garde sa valeur en service. À une appli qui a d'autres réglages de nommer ceux qui peuvent revenir : jamais un accès, un groupe ni un secret |
| `publique(d) -> dict` | configuration montrée par la page ; retirer tout secret, même chiffré. La console et `socle-config-reelle` gardent la version complète |

## Cycle

`ksocle.appliance.cycle`, utilisable avec n'importe quel `Format` :

| Fonction | Rôle |
|---|---|
| `signee() -> Signee` | `etat` (`aucune`, `illisible`, `valable`), `n`, `config`, `refusees`, `premiere`, `raison` |
| `courante() -> dict` | configuration signée ; à défaut dernière copie appliquée, puis `defaut()` |
| `changer(d, motif, auteur) -> dict` | valide, enregistre, applique |
| `retour(n, motif, auteur) -> dict` | version `n` réenregistrée si elle n'est pas la courante, appliquée s'il y a un écart |
| `premiere(d, motif) -> dict` | seule écriture permise à un démarrage ; refusée si `signee().premiere` est faux |
| `demarrage() -> dict` | avant le réseau : dernière version valable écrite dans le système, alertes ; n'enregistre rien |
| `reelle() -> str` | texte des réglages réels |
| `ecart() -> list` | différences entre la version signée et les réglages réels, à l'instant |
| `console_lire`, `console_ecrire`, `appliquer_fichier` | crochets de la console et du socle |

## Commande de l'appli et crochets du socle

`/usr/sbin/<appli>-ctl` : `exec /usr/bin/python3 -B -P -s -m ksocle.appliance <appli>_socle "$@"`, avec
`PYTHONPATH=/usr/lib/<appli>-socle:/usr/lib/<appli>/app/_vendor`. Root n'importe ni le code de l'appli ni ses paquets.

| `app.conf` | Commande |
|---|---|
| `SOCLE_CONFIG_REELLE` | `<appli>-ctl socle-config-reelle` |
| `SOCLE_CONFIG_DESTINATION` | `<appli>-ctl socle-config-destination` + `envoyer FICHIER NOM`, `lister`, `recuperer NOM FICHIER TAILLE_MAX`, `supprimer NOM` |
| `SOCLE_CONFIG_APPLIQUER` | `<appli>-ctl socle-appliquer` |
| `SOCLE_CONFIG_REVENIR` | `<appli>-ctl socle-config-revenir` + `ACTUELLE\|- ANCIENNE SORTIE` : version choisie au démarrage ou reprise de la destination, avant signature ; échec = version non reprise |
| `SOCLE_CONSOLE` | `<appli>-ctl socle-console` |
| `SOCLE_COUPURE` | `<appli>-ctl coupure` + `etat`, `retablir --qui QUI` |
| `SOCLE_REINITIALISER` | `<appli>-ctl socle-reinitialiser` + `pret CHOIX`, `appliquer CHOIX` (`reglages` ou `donnees`) |
| `SOCLE_SAIN`, `SOCLE_ALERTE`, `SOCLE_NETTOYAGE_PRET`, `SOCLE_VOIE_PRETE` | `socle-sain`, `socle-alerte`, `socle-nettoyage-pret`, `socle-voie-prete` |
| `SOCLE_INSTALLATION_QUESTIONS`, `SOCLE_INSTALLATION_AUTO` | `socle-installation`, `socle-installation-auto` |

`app.conf` porte aussi `SOCLE_COULEUR="#rrvvbb"` (écran de la machine) ; `SOCLE_COMPTE_MAINTENANCE` n'existe plus.

`enroll-code` rend le code 3 quand un administrateur existe déjà.

Sans crochet : `premier`, `socle-config`, `socle-agent`, `banniere`, `reset-admin`, `enroll-code [--new]`, `version`,
`unites DOSSIER` (construction), et les commandes de `ctl`.

**Destination** : celle de la sauvegarde de l'application, réglée dans l'interface. Code 69 si elle est absente ou locale (une
copie sur la machine elle-même n'en est pas une). Le transfert tourne sous le compte du service, qui détient le mot de passe
de la destination ; root n'échange avec lui que les octets du fichier et un nom contrôlé (`….kconf`).

**Redémarrage accordé** (nettoyage, bascule) : de l'accord à l'arrêt, aucun travail neuf ne démarre (pause « nettoyage », dix minutes
au plus). Les travaux sont relus une fois la pause posée ; redémarrage abandonné, le socle appelle `socle-voie-prete apres
nettoyage annulee` et la pause est levée.
Même règle ailleurs : Kubernetes marque le nœud « unschedulable » pendant un drain, `kubectl uncordon` le rouvre
(<https://kubernetes.io/docs/tasks/administer-cluster/safely-drain-node/>) ; Proxmox VE marque le nœud en maintenance indisponible
pour la haute disponibilité jusqu'à sa remise en service (<https://pve.proxmox.com/pve-docs/ha-manager.1.html>).

**Coupure** : l'état root est dans `/var/lib/<appli>-coupure` (0700, à ajouter à `SOCLE_PERSISTE`). La route de santé répond
pendant une coupure : une interface coupée n'est pas une version malade.

## Accès système et réinitialisation

Un seul compte système : `root`. Le socle garde son mot de passe en empreinte, ouvre et ferme l'accès, tient la durée et le pare-feu
(`socle_acces.py`) ; ce module apporte les actions du moteur root, les routes, la carte de la page et le bandeau.

| Règle | Où |
|---|---|
| D'usine, ni shell à la console ni SSH. Sans mot de passe root défini, rien ne s'ouvre. | socle |
| Ouvert 1 h, 8 h ou jusqu'à désactivation ; SSH en option, limité à 16 réseaux au plus. | `acces_systeme_ouvrir` |
| Ouvrir, changer le mot de passe root ou les clés SSH, réinitialiser : mot de passe de confirmation. Fermer : aucune confirmation. | moteur |
| Accès ouvert : bandeau sur toutes les pages, pour les administrateurs, avec l'auteur et la fin. | `suivreAcces()` |
| Mot de passe root au déploiement : `<appli>.root_password` (OVF) ou secret `root_password` du fichier de setup, 12 à 256 caractères, lu à la première mise en service seulement. Refusé : alerte `<appli>-root`, le démarrage continue. | `premier` |
| Réinitialiser les réglages : comptes, jetons, réglages, certificats et configuration effacés ; données de l'appli, journal d'audit et clé du coffre gardés. | `reinitialisation()`, `reglages-effacer` |
| Réinitialiser les données : le socle vide en plus `SOCLE_PERSISTE`. | socle |
| Refusé pendant un travail en cours ou une mise en service. | `pret` |

L'effacement a lieu au démarrage suivant, avant le service ; coupé au milieu, il reprend au démarrage d'après.

Produits dont ces règles viennent :

- TrueNAS : service SSH à n'ouvrir que si nécessaire, connexion de root déconseillée —
  <https://www.truenas.com/docs/scale/25.04/scaletutorials/systemsettings/services/sshservicescale/>. Ici root est le seul compte : la
  durée, les réseaux et le bandeau compensent.
- FortiGate : deux réinitialisations, dont `factoryreset2` qui garde une partie des réglages —
  <https://docs.fortinet.com/document/fortigate/6.0.0/cli-reference/596518/factoryreset2>.

## Unités

`<appli>-ctl unites DOSSIER` écrit à la construction `<appli>`, `-premier`, `-socle`, `-socle-config`, `-echec`, `-coupure`,
`-coupure-maj` (`.service`), `-coupure.path`, `-coupure.timer`, et rend sur sa sortie celles à activer. Gabarits :
`ksocle/systeme/*.in`. L'appli ne garde que ses compléments, dans `appliance/systemd/<appli>.service.d/*.conf`. Le service porte
`After=socle-config-arret.service` : à l'arrêt, le socle relit les réglages après l'arrêt du service.

## Service

| Module | Rôle |
|---|---|
| `ksocle.appliance.page` | `installer(app, socle, nom)` : routes `/api/v1/immuable/*` |
| `ksocle.appliance.travaux` | travaux annoncés au moteur root, pause de mise en service ; `t.avance()` : preuve d'avancement, la `duree` repart de là (travail qui peut durer des jours) ; `suite=True` : partie d'un travail déjà accepté ; `annonce_exigee=True` : ne commence pas s'il ne peut pas être annoncé |
| `ksocle.appliance.sante` | `reponse()`, `relancee()` |
| `ksocle/page_setup/generer.py` | page autonome `<appli>-setup.html`, depuis `appliance/setup/setup.json` (`appli`, `label`, `logo`, `plus`) ; jouée par la construction |
| `/ksocle/appliance/immuable.js` | page « Système immuable » ; cartes propres à l'appli : `IMMUABLE_CARTES.push({si, html, brancher})` |

Tâches à lancer par l'appli : `sante.relancee(socle.securite.boucle)`, `sante.relancee(socle.coupure.boucle)`.

Accès système : `GET`, `POST`, `DELETE /api/v1/immuable/acces`, `POST …/acces/root`, `POST …/acces/cles`,
`POST /api/v1/immuable/reinitialiser`.

Routes ajoutées : `POST /api/v1/immuable/config/garder`, `POST …/config/remettre`, `GET …/config/distantes`,
`GET …/config/distantes/{id}`, `POST …/config/distantes/{id}/reprendre`. L'écart est dans `GET /api/v1/immuable`
(`config.ecart`).

## Alertes

Du module : `<appli>-setup`, `<appli>-donnees`, `<appli>-mdp-appliance`, `<appli>-maj-retenue`, `<appli>-root`, `socle-config-refusee`,
`socle-config-invalide`, `socle-config-cle`, `socle-config-indisponible`, `socle-config-retour-arriere`,
`socle-proprietes-ignorees`. Du socle : `socle-config-ecart`, `socle-config-controle`, `socle-config-arret`.

## Essais communs et contrôle des copies

- Sources des essais : `essais/appliance/`, hors du wheel ; leurs empreintes sont dans `ksocle/appliance/essais.json`.
- `tools/integrer.py <…>/_vendor --essais <…>/appliance/tests/commun` fige aussi les essais communs ; ils lisent la
  déclaration de l'appli et sont joués par sa suite.
- `python3 -m ksocle.appliance.controle <dépôt>` : code 1 si une fonction du module est recopiée dans l'appli, si les essais
  communs manquent ou ont changé, si un crochet manque dans `app.conf`. Joué par les essais et avant la construction.

  Autre arborescence : `--appliance`, `--declaration`, `--nom`, `--essais` (chemins relatifs au dépôt).