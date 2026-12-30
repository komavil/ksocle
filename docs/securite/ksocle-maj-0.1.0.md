# ksocle-maj 0.1.0 — revue de sécurité (2026-12-28)

Périmètre : service de mise à jour des applis en Docker Compose (`ksocle-maj/`, service et proxy filtrant du socket,
même image), côté appli (`ksocle/conteneur.py`, `ksocle/admin/maj.py`, route `/api/v1/updates/*`), blocs compose
(`ksocle-maj/compose-exemple.yml`, `deploiement/docker-compose.yml` de kastel, kigrate, kstore-vcenter, kisk, kyslog),
Dockerfiles et workflows de publication d'image (`.github/workflows/image.yml`, `ksocle-maj.yml`), chart Helm de kastel.

Méthode : trois agents experts — n° 1 application / API, n° 2 système et chaîne de fabrication, n° 3 attaquant —
ont fait chacun leur revue, puis un tour croisé (chacun a relu les constats des deux autres et les corrections), puis
une contre-vérification des corrections du tour croisé. Lecture du code, essais en Python contre le code (moteur
Docker simulé, faux serveurs HTTP sur socket Unix et TCP). **Aucun Docker réel, aucune image construite, aucune VM** :
le comportement du moteur (décodage JSON en Go, `RepoDigests`, `Created`) est déduit de sa documentation, à confirmer
au premier essai de bout en bout (`docs/a-construire.md` du workspace).

Avis : C = confirmé par un autre expert, X = contesté, NV = non revérifié. Tests de non-régression :
`tests/test_ksocle_maj_revue.py` (R1…R17 premier tour, X1…X7 tour croisé), `tests/test_ksocle_maj.py`,
`tests/test_conteneur.py` (182 tests verts avec `test_maj_page.py`, le 2026-12-28).

## Constats du premier tour

| N° | Gravité | Constat | Avis | Correctif (test) |
|---|---|---|---|---|
| E2-1 = E3-1 | haute | Images du compose (ksocle-maj, proxy, busybox) non épinglées, actions GitHub par tag, aucune attestation : un tag déplacé ou une action compromise livre du code arbitraire avec accès au socket | n° 2 C, n° 3 C | `busybox:1.37@sha256:…`, `FROM tag@sha256` partout, actions épinglées par SHA (résolues le 2026-12-28), `actions/attest` v4.2.2 (attestation Sigstore poussée avec l'image, `gh attestation verify`), le job `annonce` écrit l'empreinte de ksocle-maj dans le compose joint à la release et échoue si une image n'est pas épinglée ; Dependabot (actions, docker) (R17) |
| E2-2 | moyenne | Le proxy de socket choisi (liste blanche de chemins) ne lit ni requête ni corps : `fromSrc`, conteneur privilégié, actions hors projet ; expressions non ancrées | n° 1 C, n° 3 C | proxy maison `ksocle_maj/proxy.py` : chemin ancré, requête exacte, corps contrôlé, conteneurs du projet seulement (R16) — voir X1 |
| E2-3 | moyenne | Cache de construction partagé (empoisonnement), dépendances de test sans empreinte, toolchain non épinglée | n° 3 C | `no-cache: true`, aucun cache gha, `pip install --require-hashes` (`requirements-ci.txt` par pip-compile), actions par SHA, `cargo-xwin@0.25.0` (R17) |
| E2-4 | moyenne | kisk / kyslog : `packages: write` au niveau du workflow, identifiants Git persistés | — | `contents: read` au niveau du workflow, `packages` / `id-token` / `attestations` au seul job `image`, `persist-credentials: false` partout (R17) |
| E2-5 | moyenne | `MaskedPaths` / `ReadonlyPaths` recopiés : durcissements ajoutés depuis par le moteur perdus | n° 1 C | retirés sauf `systempaths=unconfined` ; le proxy les refuse s'ils diffèrent (R8, R16) |
| E3-2 | moyenne | Conteneurs `docker compose run` recréés et relancés | n° 1 C, n° 2 C | étiquette `oneoff` exclue (service et proxy) (R1, R16) |
| E3-3 | moyenne | Mise à jour interrompue jamais réparée (état en mémoire seulement) | n° 1 C | `operation.json` (0600, écriture atomique) relu par `reprendre()` : terminé si sain, sinon retour arrière ; illisible = mises à jour refusées (R7) — voir X7 |
| E3-4 = E1-1 | moyenne | Sans jeton : en-têtes géants (RSS 32 → 219 Mo), fils illimités, pas de délai | C, C | 10 s par lecture, 8 connexions (503), 16 Kio d'en-têtes (R12) — voir X6 |
| E1-3 = E2-6 = E3-5 | moyenne | Renommage ou création ratés : appli laissée arrêtée ; nom trop long ; nom « -ksocle-ancien » pris ailleurs | C, C | pas noté avant l'arrêt, retour arrière qui renomme si besoin et retrouve un conteneur créé dont l'Id est perdu ; longueur et nom global contrôlés (R3, R4, R5) |
| E3-7 | moyenne | Retour silencieux à l'ancienne image par un `docker compose up -d` ultérieur (version de `.env`) | n° 1 C | **atténué** : rappel dans le journal de l'opération et la doc ; limite de conception (ksocle-maj n'écrit pas le `.env`) (R10) |
| E3-8 | moyenne → basse | Volumes anonymes non repris | n° 2 X (aucun `VOLUME` dans nos images), n° 3 maintenu (`volumes: [/data]` d'un compose client), n° 1 : garder | repris par leur nom (défense en profondeur) ; basse (R9) |
| E1-5 | basse-moyenne | Annonce : redirections suivies sans contrôle (https → http, mémoire, SSRF) | n° 3 C | https à chaque saut, 3 redirections, 64 Kio en flux, hôtes de la forge seulement (R15) |
| E1-2 | basse | Verrou bloqué si le fil ne démarre pas | n° 3 C | verrou rendu, 503 (R6) |
| E1-4 | basse | `log_message` plante sur une ligne de requête illisible | C | lecture sûre (R12) |
| E1-6 | basse | Client du service : jeton renvoyé sur redirection | n° 3 C | ni redirection ni proxy HTTP de l'environnement (R14) |
| E3-6 | basse | Exceptions hors liste : pas de retour arrière | C | `except Exception` (R5) |
| E2-7 | basse | Doc : « socket en lecture seule » (le `:ro` d'un socket ne limite pas l'API) | n° 3 C | doc et compose corrigés |
| E2-8 | basse | kisk / kyslog sans `.dockerignore` | — | ajoutés |
| E2-9 | basse | Secrets en variables d'environnement (kisk, kyslog) | — | **partiel** : `<NOM>_FILE` (secret Docker) pour `KISK_TOKEN`, `KISK_CLE_PASSERELLE`, `KYSLOG_CLE_PASSERELLE`, exemple commenté ; la variable reste le défaut (installer.sh) (tests `test_secrets_fichiers.py`) |
| E1-9 | info | `/updates/service` lisible par le rôle lecture, un appel au service par lecture | — | opérateur ; une lecture par 2 s (R14) |
| E2-10 | info | Jeton à effacer à l'arrêt ; nom temporaire fixe (EACCES après plantage) | — | effacé au SIGTERM ; nom aléatoire `O_EXCL` (R13) |
| E1-7 | basse | Garde anti-force brute globale : un voisin peut bloquer l'appli 60 s | C | **accepté** : seule l'appli est sur le réseau `maj` |
| E1-8 | basse | Échecs de réauthentification non audités | C | **accepté** : comportement commun du socle, hors périmètre |
| E2-11 = E3-9 | info | Image et annonce de son empreinte viennent du même compte GitHub | C | **documenté** : l'empreinte protège contre un registre ou un tag modifié, pas contre le compte ; l'attestation dit quel workflow a construit |
| E2-12 | info | Versions des actions invérifiables hors ligne | — | épinglées par SHA, résolues par l'API GitHub le 2026-12-28 |

## Constats du tour croisé (sur les corrections)

| N° | Gravité | Constat | Avis | Correctif (test) |
|---|---|---|---|---|
| X1 (n° 2 N1 = n° 3 N1) | **haute** | Le moteur décode le corps en Go (champs sans casse, dernière valeur) ; le proxy contrôlait en Python puis relayait les octets bruts : `hostconfig` en minuscules, `privileged` dans `HostConfig`, `HostConfig` en double, `image` en minuscules passaient — root sur l'hôte pour un ksocle-maj compromis | n° 2 C, n° 3 C (côté Go déduit, non exécuté) | lecture stricte : doublons refusés à tous les niveaux, champs de l'API v1.44 seulement à la casse exacte, clés ASCII ; corps **réécrit** par le proxy (X1) |
| X2 (n° 1 P1 = n° 2 N2 = n° 3 N3) | basse-moyenne | Volume en lecture seule de l'existant redemandable en écriture (ex. volume du jeton) | C, C | drapeau `RW` repris, règle limitée aux volumes anonymes (X2) |
| X3 (n° 1 P2 = n° 3 N3) | moyenne | Contrôle « pas de root » contournable : `User` omis quand le compose l'imposait, `0000`, `00`, `1000:0` | C | utilisateur imposé par le compose exigé tel quel ; tout UID ou GID nul refusé (X3) |
| X4 (n° 1 P3 = n° 2 N3 = n° 3 N3) | basse | Version plus ancienne acceptée ; limites de ressources retirables ; alias DNS d'un autre service ; `Cmd` / `Entrypoint` libres | C, C | version strictement plus récente que l'existant ; mémoire, processus, CPU, OOM, redémarrage identiques ; alias et adresses de l'existant seulement ; `Cmd` / `Entrypoint` absents ou identiques (X4) ; **reste** : variables d'environnement et healthcheck libres, dans l'image de l'appli et avec ses droits (documenté) |
| X5 (n° 2 N4, n° 3 N4) | basse / info | Nom de client vide = tout le monde admis ; nom reçu relayé au lieu de l'Id contrôlé | — | nom vide = personne, refus de démarrer ; Id complet relayé (X5) |
| X6 (n° 1 E1-1, n° 3 N5) | basse | Délai par lecture et non par requête : un octet toutes les 9 s tient les 8 places | C | 30 s par requête (minuteur qui coupe la connexion), aussi dans le proxy jusqu'à la fin de la lecture (X6) |
| X7 (n° 3 N2) | moyenne | Reprise : un `operation.json` resté après un retour arrière raté, puis un `docker compose up -d` de l'administrateur → le conteneur recréé était pris pour « le nouveau » et supprimé à chaque redémarrage | — | « le nouveau » seulement s'il porte l'image visée et a été créé après le début du pas ; ancien disparu = rien n'est touché, opération close ; commande `python -m ksocle_maj oublier` (X7) |
| X8 (n° 1 P4) | info | `images/sha256:<id>/json` admettait toute image de l'hôte | — | admise seulement si un tag ou une empreinte est du dépôt (R16) |
| X9 (n° 1 P5, P6) | info | `Cgroup` absent des réglages sensibles ; JSON très imbriqué ou sans `Id` : gestionnaire coupé | — | ajouté ; erreurs attrapées (502) ; Id contrôlé (`[0-9a-f]{64}`) |
| X10 (n° 1, n° 2) | basse | `test_ksocle_maj_revue.py` seul ne se chargeait pas ; la CI ne lançait que `test_ksocle_maj.py` | C | `conftest.py` ; la CI lance aussi la revue et `test_conteneur.py` |
| X11 (n° 2 N6) | basse | Compose du dépôt : ksocle-maj par version (pas d'empreinte) ; empreinte résolue à la release sans vérifier l'attestation | — | **accepté** : l'empreinte n'existe qu'après la première construction ; à ajouter au dépôt après la première publication (`docs/a-construire.md`) ; vérification `gh attestation verify` documentée |
| X13 (n° 3, contre-vérification) | basse | `MacAddress` de `Config`, limites de débit disque et réglages CPU restants (`BlkioDevice*`, `CpuCount`, `CpuPercent`, `IOMaximum*`) libres ; `DNSNames` du point réseau admis | — | comparés à l'existant ; `DNSNames` hors schéma (calculé par le moteur) (X4) |
| X14 (n° 2, contre-vérification) | basse-moyenne | Étiquettes libres hors projet / service : `traefik.http.routers…` ajoutable, routes publiées ou détournées sur un outil de l'hôte qui lit les étiquettes | — | étiquettes identiques à l'existant (hors `org.opencontainers.*`, `com.docker.compose.image`) (X4) |
| X12 (n° 1 E1-5) | basse | SSRF aveugle (GET https) vers un hôte interne par les liens d'une release | — | hôtes de la forge de la source seulement (R15) |

Contre-vérification des corrections du tour croisé (experts n° 2 et n° 3, 2026-12-28) : X1 à X7 fermés, aucune voie
vers root sur l'hôte ni hors du projet trouvée (scripts `proxy_casse.py`, `reprise2.py`, `proxy_x.py`, `test_casse.py`,
`test_tour3.py` rejoués) ; X13 et X14 relevés à cette occasion, corrigés ensuite. **Résiduel accepté** : variables
d'environnement, dossier de travail, volumes anonymes et healthcheck du conteneur recréé restent au choix de
ksocle-maj — effet limité à l'appli (même image du dépôt, mêmes droits, mêmes données) ; un ksocle-maj compromis peut
donc altérer l'appli, pas l'hôte.

## Jugés sains par les trois experts

Aucune sortie du projet compose par le code de ksocle-maj ; aucune élévation de droits par la recréation (copie de la
configuration existante) ; jeton (fichier relu à chaque appel, comparaison à temps constant) ; réseaux internes sans
sortie ; conteneurs non root, racine en lecture seule, `cap_drop: ALL`, `no-new-privileges` ; workflows sans
injection `${{ }}` dans `run:` ; chart Helm (pas de ksocle-maj en Kubernetes) ; requêtes du proxy relues puis
réencodées, `fromSrc` refusé, `Transfer-Encoding` refusé, suppression sans `v=1`.

## Reste au premier essai réel

Construire ksocle-maj et une appli, puis : mise à jour réussie, santé en échec et retour arrière, autre image refusée,
corps ambigus de X1 envoyés au proxy devant un vrai moteur (refus 403 attendu), reprise après `docker kill` du service
pendant l'attente de santé, `gh attestation verify` de l'image publiée.
