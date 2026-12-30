# Charte graphique commune

Fichiers : `ksocle/web/charte/charte.css` (feuille commune, thèmes sombre et clair), `ksocle/web/socle/prefs.js`
(thème et langue posés avant le premier rendu), `ksocle/web/charte/exemple.html` (disposition et composants).
Référence visuelle : feuille de style de kyslog.
`charte.css` est **générée** par `tools/extraire-charte.py` depuis la feuille de kyslog (règles propres à kyslog
écartées : gravités, histogramme, journal, console) : corriger la référence puis relancer, jamais à la main.

## Utiliser la charte dans une appli

1. À la construction : `ksocle.copier_web(<dossier statique>)` (ou servir `ksocle.chemin_web()` sous `/static/`).
2. Dans `<head>` : `<script src="socle/prefs.js"></script>` **avant** `<link rel="stylesheet" href="charte/charte.css">`,
   puis la feuille propre de l'appli (compléments seulement, mêmes variables `--surface`, `--text`, `--cyan`…).
3. `<html data-appli="<appli>">` : clés `localStorage` `<appli>.theme` et `<appli>.lang`.

## Disposition

- Barre du haut `.topbar` (noire dans les deux thèmes) : `.brand` (logo + nom), `.host-chip` (hôte, version), espace,
  alertes, menu utilisateur `.tb-user` (compte, langue, thème, déconnexion).
- Menu d'aide : le logo et le nom (`.brand`) deviennent un bouton suivi d'un chevron (`.ks-aide` > `button.brand.ks-aide-btn`
  + `ul.ks-aide-menu`), même visuel ; entrées Site web, Prérequis, Documentation, Base de connaissances, ouvertes dans
  un nouvel onglet ; survol, clic, toucher et clavier ; menu déroulant au thème clair ou sombre, bouton aux couleurs
  de la barre noire (`socle/aide.js`, `socle/aide.css`, `docs/integration.md`).
- Colonne de gauche `.sidenav` : groupes `.nav-group` / `.nav-group-title` ; **Exploitation**, puis
  **Infrastructure** (Ports, adresse `#/ports`), puis **Administration** (Accès & sécurité, Paramètres, Mises à jour,
  Configuration, Sauvegarde de l'application, Alertes, Journal d'audit, puis **À propos** en dernier). Page d'accueil =
  tableau de bord. Une appli qui a déjà sa section Infrastructure y place Ports (`socleNavInfra({ titre: false })`)
  au lieu d'en créer une seconde.
- Page **Accès & sécurité** : un onglet par fonction (Comptes locaux, Double authentification, Keycloak, Active
  Directory, Jetons d'API, Sessions et mots de passe), seulement celles que l'appli propose ; chaque onglet commence
  par une phrase qui dit à quoi il sert, son titre porte l'état (nombre, « 1/3 », point actif / inactif) ; onglet
  ouvert dans l'adresse (`#/access?onglet=totp`). Exemple : `charte/acces-exemple.html`.
- Contenu `.main > .page` : en-tête `.ph` (titre `h1`, `.sub`, actions `.ph-actions`), puis `.kpi-row`, `.grille`,
  `.card` (`.card-head` / `.card-title` / `.card-body`).
- Connexion et assistant : `.auth-wrap`, `.auth-card`, `.setup-wrap`, `.wiz` (écrans de `socle/socle.js`).
- Bouton **Setup** (barre du haut, avant le menu utilisateur) : `.tb-setup` + `.tb-setup-pastille` (« 3/7 »), halo
  `.pulse` qui respire en 2,4 s tant que l'assistant de configuration n'est pas fini, coupé par
  `prefers-reduced-motion` ; caché ensuite, l'assistant reste dans le menu (`socle/setup.js`, `socle/setup.css`,
  exemple `charte/setup-exemple.html`). Assistant : même cadre `.wiz` que celui du premier démarrage.

- Une appli sans squelette à elle prend la coquille commune (`socle/coquille.js`, `socle/coquille.css`) : elle pose cette
  disposition, le routage, la connexion et le menu du téléphone ; l'appli donne seulement son menu et ses écrans.
  `docs/integration.md`.

## Composants

| Besoin | Classes |
|---|---|
| Boutons | `.btn` (secondaire), `.btn-primary`, `.btn-danger`, `.btn-danger-plein`, `.btn-sm`, `.btn-block` |
| Champs | `.champ` > `label` + `.input` / `select.input` / `textarea.input` + `.aide` ; erreur `.form-erreur` ; grilles `.form-2`, `.form-3`, `.form-pile` |
| Tableaux | `.tbl-wrap > .tbl`, tri `th.tri` + `.sens`, ligne cliquable `tr.clic`, `.num`, état vide `.vide` |
| Pastilles d'état | `.pill-ok`, `.pill-warn`, `.pill-danger`, points `.point.ok/.ko` |
| Messages | `.note`, `.note-warn`, `.note-danger`, `.resultat.ok/.ko/.attention`, `.bandeau-erreur`, `.toast`, `.toast.erreur` |
| Fenêtres | `.voile-dlg > .dlg` (`.dlg-tete`, `.dlg-corps`), panneau latéral `.detail` |
| Onglets, segments | `.onglets a.on` (liens), `.seg button.on` ; onglets accessibles du socle : `.socle-onglets[role=tablist] > .socle-onglet[role=tab][aria-selected]` + `.socle-panneau[role=tabpanel]`, état `.onglet-etat` / `.onglet-nb`, phrase d'en-tête `.onglet-intro` (`htmlOnglets`, `htmlPanneau`, `brancherOnglets` de `socle/socle.js` : flèches, Début / Fin, tabindex roulant ; passent à la ligne sous ~1200 px) |
| Chargement | `.chargement` + `.roue` |
| À propos | `.apropos`, `.ap-infos`, `.ap-slogan` (écran fourni par `socle/socle.js`) |

## Règles d'usage

- Texte ≥ 12 px ; contraste ≥ 4,5:1 (WCAG AA) entre `--text`, `--text-2`, `--text-3`, `--link` et les surfaces
  `--bg`, `--surface`, dans les deux thèmes ; jamais de gris foncé sur fond sombre. Vérifié par
  `tests/test_charte.py`.
- Aucun texte en dur : FR et EN par clés de traduction.
- Page trop dense : un onglet par fonction (motif ARIA « Tabs ») plutôt qu'une pile de cartes ; onglet gardé dans
  l'adresse.
- Toute action destructive : fenêtre de confirmation qui rappelle l'objet visé, bouton `.btn-danger`.
- Avertissement important en **gras** (`<b>` dans `.note-warn`).
- Icônes SVG du jeu commun de l'appli (`.ico`), pas d'images bitmap dans l'interface.
- Largeur : confortable dès 1280 px, utilisable à 1024 px (règles `@media` de la feuille).
- Thème détecté (`prefers-color-scheme`) à la première visite, choix *Auto / Clair / Sombre* gardé ensuite.
