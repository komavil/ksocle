#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# tester-applis.sh — essaie un ksocle CANDIDAT contre la suite de tests unitaires de chaque appli, AVANT publication,
# sans rien reconstruire et sans rien écrire dans les dépôts des applis.
#
# Pourquoi : chaque appli fige sa version de ksocle (_vendor/, dans l'image de l'appli) et la publie testée avec son
# code. Essayer le candidat contre toutes les applis avant de le publier dit lesquelles pourront le reprendre telles
# quelles, et évite de découvrir une régression appli par appli.
#
# Méthode, pour chaque appli du tableau ci-dessous :
#   1. copie de travail temporaire de l'arbre de l'appli (rsync, sans .venv, .git, dist, node_modules, gros fichiers) ;
#   2. dans cette copie, `_vendor/ksocle` est remplacé par le candidat : wheel construit dans le dossier temporaire
#      (tools/construire-wheel.py) puis extrait par tools/integrer.py, pour que `ksocle.integrite()` reste juste ;
#   3. pytest lancé dans la copie avec le python du venv de l'appli (venv créé seulement s'il manque, dans le cache
#      hors dépôt, à partir des requirements de l'appli) ;
#   4. en cas d'échec seulement : même suite relancée avec la copie figée de l'appli (référence), pour classer
#      « échec dû au candidat » (tests qui passent avec la copie figée) ou « échec déjà présent » ;
#   5. témoin : le chemin d'où les tests ont réellement importé ksocle est relevé ; s'il n'est pas dans la copie de
#      travail, l'appli est marquée « non essayée » (l'essai ne prouverait rien).
# Dossier temporaire sous ${TMPDIR:-/tmp}, supprimé à la fin (sauf --garder).
#
# Usage : outils/tester-applis.sh [--appli NOM]... [--ksocle DOSSIER] [--projets DOSSIER] [--garder] [-j N]
#                                 [--delai SECONDES] [--liste]
#   --appli NOM       n'essayer que cette appli (répétable) ; défaut : toutes celles du tableau
#   --ksocle DOSSIER  dépôt du ksocle candidat (défaut : celui où vit ce script)
#   --projets DOSSIER dossier qui contient les dépôts des applis (défaut : le parent du dépôt de ce script, ou
#                     KSOCLE_PROJETS)
#   KSOCLE_DOSSIER_KLAB (variable) : dossier du dépôt de klab, s'il ne s'appelle pas « klab »
#   --garder          garder le dossier temporaire (copies de travail, sorties de pytest) et afficher son chemin
#   -j N              N applis en parallèle (défaut : 4)
#   --delai S         durée maximale d'une suite, en secondes (défaut : 1800)
#   --liste           afficher le tableau des applis et sortir
# Code de retour : 0 = aucune appli en échec ; 1 = au moins une appli en échec (dû au candidat ou déjà présent) ;
#                  2 = erreur d'usage ou de préparation.

set -u -o pipefail

# ---------------------------------------------------------------------------------------------------- tableau des applis
# nom | racine | exécution | tests | venv | _vendor | requirements
#   racine       dépôt de l'appli, relatif au dossier des projets
#   exécution    sous-dossier de la racine d'où pytest est lancé ("." = la racine)
#   tests        arguments de pytest (dossiers de tests relatifs au dossier d'exécution)
#   venv         venv existants à essayer dans l'ordre, séparés par ":" (relatifs à la racine, ou ~/…) ; le premier
#                qui a pytest est pris ; "-" = aucun
#   _vendor      dossier `_vendor` (qui contient `ksocle/`), relatif à la racine
#   requirements fichiers requirements relatifs à la racine, séparés par des espaces : servent à créer le venv dans
#                le cache quand aucun venv de la colonne précédente n'existe ; "-" = aucun
# Appli sans venv utilisable ni requirements, ou sans tests : « non essayée : <raison> », jamais un échec muet.
APPLIS=(
  "kyslog|kyslog|site|tests|site/.venv|site/app/_vendor|site/requirements.txt site/requirements-dev.txt"
  "kisk|kisk|.|tests tools/docs|.venv|backend/app/_vendor|requirements.txt requirements-dev.txt"
  "kuvago|kuvago|.|tests|.venv|backend/app/_vendor|requirements.txt requirements-dev.txt"
  "konfora|konfora|.|tests|.venv|backend/app/_vendor|requirements.txt requirements-dev.txt"
  "kertivo|kertivo|.|tests|.venv|backend/app/_vendor|requirements.txt requirements-dev.txt"
  "kartovia|kartovia|.|tests|.venv|backend/app/_vendor|requirements.txt requirements-dev.txt"
  "kompendo|kompendo|.|tests|.venv|backend/app/_vendor|requirements.txt requirements-dev.txt"
  "automation|automation|.|tests tools/docs|.venv|backend/app/_vendor|requirements.txt requirements-dev.txt"
  "kassette|kassette|.|tests/unit|~/.cache/kassette-venv:~/.local/kassette-tools/venv|kassette/_vendor|-"
  "kbmc|kbmc|.|tests tools/docs|~/.local/kbmc/venv|kbmc/_vendor|-"
  "kstore|kstore|.|tests/unit|~/.cache/kstore-venv:~/.local/kstore-tools/venv|kstore/_vendor|-"
  "kigrate|kigrate|.|tests/unit tools/docs|~/.local/kigrate-tools/venv|server/kigrate/_vendor|tests/requirements-ci.txt"
  "kastel|kastel|server|tests|~/.cache/kastel-venv:~/.local/kastel-tools/venv|server/kastel/_vendor|server/requirements-ci.txt"
  "kstore-vcenter|kstore-vcenter|.|tests|~/.cache/kvcp-tests-venv|server/kvcp/_vendor|tests/requirements-ci.txt"
  "klab|${KSOCLE_DOSSIER_KLAB:-klab}|backend|tests|.local/venv|backend/app/_vendor|backend/requirements.txt"
  "kdeploy|kdeploy/.worktrees/socle-immuable|.|tests|-|app/_vendor|requirements.txt"
  "kcenter|kcenter/kcenter-socle|docker-build|tests|-|docker-build/_vendor|-"
)

# Jamais copiés dans la copie de travail (ni utiles aux tests, ni petits).
EXCLUS=(.git .venv venv node_modules dist build iso target .local .worktrees __pycache__ .pytest_cache .mypy_cache
        .ruff_cache .angular build-ctx '*.ova' '*.iso' '*.vmdk' '*.qcow2' '*.img' '*.squashfs' '*.whl.partiel')
TAILLE_MAX=20m          # fichier plus gros : pas copié

# ---------------------------------------------------------------------------------------------------- options
ICI="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
KSOCLE="$ICI"
PROJETS="${KSOCLE_PROJETS:-$(dirname "$ICI")}"
GARDER=0
JOBS=4
DELAI=1800
LISTE=0
CHOISIES=()

usage() { sed -n '/^# Usage/,/^# Code de retour/p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; }
erreur() { echo "tester-applis : $*" >&2; exit 2; }

while [ $# -gt 0 ]; do
  case "$1" in
    --appli)    [ $# -ge 2 ] || erreur "--appli attend un nom"; CHOISIES+=("$2"); shift 2 ;;
    --appli=*)  CHOISIES+=("${1#*=}"); shift ;;
    --ksocle)   [ $# -ge 2 ] || erreur "--ksocle attend un dossier"; KSOCLE="$2"; shift 2 ;;
    --ksocle=*) KSOCLE="${1#*=}"; shift ;;
    --projets)  [ $# -ge 2 ] || erreur "--projets attend un dossier"; PROJETS="$2"; shift 2 ;;
    --projets=*) PROJETS="${1#*=}"; shift ;;
    --garder)   GARDER=1; shift ;;
    -j)         [ $# -ge 2 ] || erreur "-j attend un nombre"; JOBS="$2"; shift 2 ;;
    -j*)        JOBS="${1#-j}"; shift ;;
    --delai)    [ $# -ge 2 ] || erreur "--delai attend des secondes"; DELAI="$2"; shift 2 ;;
    --delai=*)  DELAI="${1#*=}"; shift ;;
    --liste)    LISTE=1; shift ;;
    -h|--help)  usage; exit 0 ;;
    *)          usage >&2; erreur "option inconnue : $1" ;;
  esac
done
[[ "$JOBS" =~ ^[1-9][0-9]*$ ]] || erreur "-j : nombre entier attendu (reçu « $JOBS »)"
[[ "$DELAI" =~ ^[1-9][0-9]*$ ]] || erreur "--delai : secondes attendues (reçu « $DELAI »)"
[ -d "$KSOCLE" ] || erreur "--ksocle : dossier absent : $KSOCLE"
KSOCLE="$(cd "$KSOCLE" && pwd)"
[ -d "$PROJETS" ] || erreur "--projets : dossier absent : $PROJETS"
PROJETS="$(cd "$PROJETS" && pwd)"
for f in ksocle/__init__.py tools/construire-wheel.py tools/integrer.py LICENSE README.md; do
  [ -f "$KSOCLE/$f" ] || erreur "$KSOCLE n'est pas un dépôt ksocle ($f absent)"
done

if [ "$LISTE" = 1 ]; then
  printf '%-15s %-36s %-13s %-22s %s\n' APPLI RACINE EXECUTION TESTS _VENDOR
  for l in "${APPLIS[@]}"; do
    IFS='|' read -r n r e t _ v _ <<<"$l"
    printf '%-15s %-36s %-13s %-22s %s\n' "$n" "$r" "$e" "$t" "$v"
  done
  exit 0
fi

# applis demandées, dans l'ordre du tableau
LIGNES=()
for l in "${APPLIS[@]}"; do
  n="${l%%|*}"
  if [ ${#CHOISIES[@]} -eq 0 ]; then LIGNES+=("$l"); continue; fi
  for c in "${CHOISIES[@]}"; do [ "$c" = "$n" ] && LIGNES+=("$l"); done
done
for c in ${CHOISIES[@]+"${CHOISIES[@]}"}; do
  trouve=0
  for l in "${APPLIS[@]}"; do [ "${l%%|*}" = "$c" ] && trouve=1; done
  [ "$trouve" = 1 ] || erreur "appli inconnue : $c (voir --liste)"
done

for o in rsync python3 timeout; do command -v "$o" >/dev/null || erreur "outil absent : $o"; done

# ---------------------------------------------------------------------------------------------------- préparation
DEBUT=$(date +%s)
TMP="$(mktemp -d "${TMPDIR:-/tmp}/ksocle-tester-applis.XXXXXXXX")" || erreur "dossier temporaire impossible à créer"
CACHE="${XDG_CACHE_HOME:-$HOME/.cache}/ksocle-tester-applis"
nettoyer() {
  local enfants
  enfants="$(jobs -pr)"
  [ -n "$enfants" ] && kill $enfants 2>/dev/null
  if [ "$GARDER" = 1 ]; then echo "Dossier temporaire gardé : $TMP"; else rm -rf "$TMP"; fi
}
trap nettoyer EXIT
trap 'exit 130' INT TERM

# Candidat : copie du dépôt ksocle dans le dossier temporaire (le wheel se construit là, jamais dans le dépôt).
mkdir -p "$TMP/candidat/tools" "$TMP/res" "$TMP/temoin"
rsync -a --exclude=__pycache__ --exclude='*.pyc' "$KSOCLE/ksocle" "$TMP/candidat/" || erreur "copie du candidat en échec"
cp "$KSOCLE/tools/construire-wheel.py" "$KSOCLE/tools/integrer.py" "$TMP/candidat/tools/" || erreur "copie des outils"
cp "$KSOCLE/LICENSE" "$KSOCLE/README.md" "$TMP/candidat/" || erreur "copie de LICENSE / README.md"
if ! python3 "$TMP/candidat/tools/construire-wheel.py" >"$TMP/wheel.txt" 2>&1; then
  cat "$TMP/wheel.txt" >&2; erreur "construction du wheel candidat en échec"
fi
VERSION="$(sed -n "s/^__version__ = '\([0-9.]*\)'.*/\1/p" "$KSOCLE/ksocle/__init__.py" | head -1)"
REV="$(git -C "$KSOCLE" rev-parse --short HEAD 2>/dev/null || echo '?')"
[ -n "$(git -C "$KSOCLE" status --porcelain -- ksocle 2>/dev/null)" ] && REV="$REV + modifications non validées"
echo "ksocle candidat : $KSOCLE (version $VERSION, $REV)"
echo "wheel candidat  : $(awk '{print $2}' "$TMP/wheel.txt")"
echo "applis          : ${#LIGNES[@]} (en parallèle : $JOBS)"
echo

# Témoin : greffon pytest qui note d'où les tests ont importé ksocle (seul fichier de son dossier, ajouté au PYTHONPATH).
cat >"$TMP/temoin/ksocle_temoin.py" <<'EOF'
import os
import sys


def pytest_sessionfinish(session, exitstatus):
    m = sys.modules.get("ksocle")
    f = os.environ.get("KSOCLE_TEMOIN")
    if f:
        with open(f, "w", encoding="utf-8") as s:
            s.write((os.path.realpath(getattr(m, "__file__", "") or "") if m else "") + "\n")
EOF

# ---------------------------------------------------------------------------------------------------- une appli
chemin() {            # chemin() RACINE VALEUR : ~/… ou absolu gardés, sinon relatif à la racine de l'appli
  case "$2" in "~/"*) echo "$HOME/${2#\~/}" ;; /*) echo "$2" ;; *) echo "$1/$2" ;; esac
}

python_appli() {      # python_appli NOM RACINE VENVS REQS -> affiche le python à utiliser, ou "!raison"
  local nom="$1" racine="$2" venvs="$3" reqs="$4" v p r liste=() args=() empreinte venv="$CACHE/venv-$1"
  if [ "$venvs" != "-" ]; then
    IFS=':' read -r -a liste <<<"$venvs"
    for v in "${liste[@]}"; do
      p="$(chemin "$racine" "$v")/bin/python"
      if [ -x "$p" ] && "$p" -c 'import pytest' 2>/dev/null; then echo "$p"; return; fi
    done
  fi
  if [ "$reqs" = "-" ]; then echo "!pas de venv avec pytest (${venvs}) ni de requirements pour en créer un"; return; fi
  read -r -a liste <<<"$reqs"
  for r in "${liste[@]}"; do
    [ -f "$racine/$r" ] || { echo "!requirements absent : $r"; return; }
    args+=(-r "$racine/$r")
  done
  empreinte="$(for r in "${liste[@]}"; do cat "$racine/$r"; done | sha256sum | cut -c1-16)"
  if [ -x "$venv/bin/python" ] && [ "$(cat "$venv/.empreinte" 2>/dev/null)" = "$empreinte" ] \
     && "$venv/bin/python" -c 'import pytest' 2>/dev/null; then
    echo "$venv/bin/python"; return
  fi
  mkdir -p "$CACHE" && rm -rf "$venv"
  if python3 -m venv "$venv" >"$TMP/res/$nom.venv.txt" 2>&1 \
     && "$venv/bin/python" -m pip install -q --disable-pip-version-check "${args[@]}" pytest >>"$TMP/res/$nom.venv.txt" 2>&1; then
    echo "$empreinte" >"$venv/.empreinte"
    echo "$venv/bin/python"
  else
    rm -rf "$venv"
    echo "!venv impossible à créer dans $CACHE ($(tail -1 "$TMP/res/$nom.venv.txt" | cut -c1-120))"
  fi
}

lancer_pytest() {     # lancer_pytest PY DOSSIER SORTIE TEMOIN TESTS… -> code de retour de pytest (124 = délai dépassé)
  local py="$1" dossier="$2" sortie="$3" temoin="$4"; shift 4
  ( cd "$dossier" && env -u PYTHONHOME -u VIRTUAL_ENV PYTHONPATH="$TMP/temoin" PYTHONDONTWRITEBYTECODE=1 \
      KSOCLE_TEMOIN="$temoin" HOME="$HOME" \
      timeout --kill-after=20 "$DELAI" "$py" -m pytest -q -rfE -p no:cacheprovider -p ksocle_temoin "$@" ) >"$sortie" 2>&1
}

echecs() {            # echecs SORTIE -> identifiants des tests en échec ou en erreur, triés
  sed -n -E 's/^(FAILED|ERROR) ([^ ]+).*/\2/p' "$1" | sort -u
}

bilan() {             # bilan SORTIE -> « 123 passed, 2 skipped » (dernière ligne de résumé de pytest)
  local l
  l="$(grep -E '(passed|failed|error|errors|skipped|no tests ran)' "$1" | grep -E ' in [0-9.]+s' | tail -1 \
        | sed -E 's/^=+ //; s/ =+$//; s/ in [0-9.]+s.*//')"
  echo "${l:--}"
}

essayer() {           # essayer LIGNE : écrit $TMP/res/<nom>.res = état|bilan candidat|durée|détail
  local nom rac exe tests venvs vendor reqs
  IFS='|' read -r nom rac exe tests venvs vendor reqs <<<"$1"
  local racine="$PROJETS/$rac" res="$TMP/res/$nom.res" t0 py copie dossier code duree
  t0=$(date +%s)
  fin() { echo "$1|$2|$(( $(date +%s) - t0 ))|$3" >"$res"; }

  [ -d "$racine" ] || { fin non_essayee - "dépôt absent : $rac"; return; }
  [ -d "$racine/$vendor/ksocle" ] || { fin non_essayee - "pas de copie figée de ksocle ($vendor/ksocle absent)"; return; }
  local t manque=""
  for t in $tests; do [ -e "$racine/$exe/$t" ] || manque="$manque $exe/$t"; done
  [ -z "$manque" ] || { fin non_essayee - "pas de tests :$manque absent"; return; }
  if ! find "$racine/$exe"/$tests -name 'test_*.py' -o -name '*_test.py' 2>/dev/null | grep -q .; then
    fin non_essayee - "pas de tests pytest dans $exe/$tests"; return
  fi
  py="$(python_appli "$nom" "$racine" "$venvs" "$reqs")"
  case "$py" in "!"*) fin non_essayee - "${py#!}"; return ;; esac

  # copie de travail (lecture seule côté dépôt de l'appli)
  copie="$TMP/applis/$nom"
  mkdir -p "$copie"
  local ex=() x
  for x in "${EXCLUS[@]}"; do ex+=(--exclude="$x"); done
  if ! rsync -a --max-size="$TAILLE_MAX" "${ex[@]}" "$racine/" "$copie/" >"$TMP/res/$nom.rsync.txt" 2>&1; then
    fin non_essayee - "copie de travail en échec ($(tail -1 "$TMP/res/$nom.rsync.txt" | cut -c1-100))"; return
  fi
  # copie figée mise de côté (référence), puis candidat intégré comme le ferait tools/integrer.py
  mkdir -p "$TMP/reference/$nom"
  rsync -a --exclude=__pycache__ "$racine/$vendor/" "$TMP/reference/$nom/_vendor/"
  local figee
  figee="$(head -1 "$racine/$vendor/KSOCLE" 2>/dev/null | sed -E 's/^ksocle-([0-9.]+)-.*/\1/')"
  mkdir -p "$copie/$vendor"
  if ! python3 "$TMP/candidat/tools/integrer.py" "$copie/$vendor" >"$TMP/res/$nom.integrer.txt" 2>&1; then
    fin non_essayee - "intégration du candidat en échec ($(tail -1 "$TMP/res/$nom.integrer.txt" | cut -c1-100))"; return
  fi
  find "$copie/$vendor" -name __pycache__ -type d -prune -exec rm -rf {} + 2>/dev/null

  dossier="$copie/$exe"
  # shellcheck disable=SC2086
  lancer_pytest "$py" "$dossier" "$TMP/res/$nom.candidat.txt" "$TMP/res/$nom.temoin" $tests
  code=$?
  local b vu
  b="$(bilan "$TMP/res/$nom.candidat.txt")"
  vu="$(cat "$TMP/res/$nom.temoin" 2>/dev/null)"
  if [ -n "$vu" ] && [ "${vu#"$(realpath "$copie")"/}" = "$vu" ]; then
    fin non_essayee "$b" "les tests importent ksocle depuis $vu, pas depuis la copie de travail"; return
  fi
  local note="copie figée ${figee:-?}"
  [ -n "$vu" ] || note="$note ; ksocle jamais importé par les tests"
  if [ "$code" = 0 ]; then fin reussi "$b" "$note"; return; fi
  if [ "$code" = 5 ]; then fin non_essayee "$b" "aucun test ramassé par pytest"; return; fi

  # échec : même suite avec la copie figée de l'appli, pour savoir à qui il est dû
  rm -rf "${copie:?}/$vendor"
  rsync -a "$TMP/reference/$nom/_vendor/" "$copie/$vendor/"
  # shellcheck disable=SC2086
  lancer_pytest "$py" "$dossier" "$TMP/res/$nom.reference.txt" "$TMP/res/$nom.temoin-ref" $tests
  local code_ref=$? nouveaux n_cand n_ref cause
  echecs "$TMP/res/$nom.candidat.txt" >"$TMP/res/$nom.echecs-candidat"
  echecs "$TMP/res/$nom.reference.txt" >"$TMP/res/$nom.echecs-reference"
  nouveaux="$(comm -23 "$TMP/res/$nom.echecs-candidat" "$TMP/res/$nom.echecs-reference")"
  n_cand=$(wc -l <"$TMP/res/$nom.echecs-candidat"); n_ref=$(wc -l <"$TMP/res/$nom.echecs-reference")
  [ "$code" = 124 ] && cause="délai de ${DELAI}s dépassé" || cause="pytest code $code"
  if [ "$code_ref" = 0 ] || [ -n "$nouveaux" ]; then
    local n=0
    [ -n "$nouveaux" ] && n=$(printf '%s\n' "$nouveaux" | wc -l)
    printf '%s\n' "$nouveaux" >"$TMP/res/$nom.nouveaux"
    fin echec_candidat "$b" "$cause ; $n test(s) en échec avec le candidat et pas avec la $note (référence : $(bilan "$TMP/res/$nom.reference.txt"))"
  else
    fin echec_present "$b" "$cause ; mêmes $n_cand échec(s) avec la $note ($n_ref en échec en référence)"
  fi
}

# ---------------------------------------------------------------------------------------------------- lancement
for l in ${LIGNES[@]+"${LIGNES[@]}"}; do
  while [ "$(jobs -pr | wc -l)" -ge "$JOBS" ]; do wait -n 2>/dev/null || true; done
  essayer "$l" &
done
wait

# ---------------------------------------------------------------------------------------------------- tableau
RETOUR=0
N_OK=0; N_CAND=0; N_PRES=0; N_NON=0
col() {              # col TEXTE LARGEUR : complète à droite, en comptant les caractères (accents) et pas les octets
  local n=$(( $2 - ${#1} )); [ "$n" -gt 0 ] || n=0
  printf '%s%*s ' "$1" "$n" ''
}
ligne() { col "$1" 15; col "$2" 21; col "$3" 36; col "$4" 6; printf '%s\n' "$5"; }
ligne APPLI RÉSULTAT "TESTS (candidat)" DURÉE DÉTAIL
ligne --------------- --------------------- ------------------------------------ ------ ------
for l in ${LIGNES[@]+"${LIGNES[@]}"}; do
  nom="${l%%|*}"
  if [ -f "$TMP/res/$nom.res" ]; then IFS='|' read -r etat b duree detail <"$TMP/res/$nom.res"
  else etat=non_essayee; b=-; duree=0; detail="essai interrompu"; fi
  case "$etat" in
    reussi)         lib="réussi"; N_OK=$((N_OK + 1)) ;;
    echec_candidat) lib="ÉCHEC dû au candidat"; N_CAND=$((N_CAND + 1)); RETOUR=1 ;;
    echec_present)  lib="échec déjà présent"; N_PRES=$((N_PRES + 1)); RETOUR=1 ;;
    *)              lib="non essayée"; N_NON=$((N_NON + 1)); detail="non essayée : $detail" ;;
  esac
  ligne "$nom" "$lib" "$b" "${duree} s" "$detail"
done
echo
# détail des échecs : tests nouveaux en échec, puis fin de la sortie de pytest
for l in ${LIGNES[@]+"${LIGNES[@]}"}; do
  nom="${l%%|*}"
  [ -f "$TMP/res/$nom.res" ] || continue
  IFS='|' read -r etat _ <"$TMP/res/$nom.res"
  case "$etat" in
    echec_candidat)
      echo "--- $nom : tests en échec avec le candidat seulement"
      if [ -s "$TMP/res/$nom.nouveaux" ] && [ -n "$(cat "$TMP/res/$nom.nouveaux")" ]; then sed 's/^/    /' "$TMP/res/$nom.nouveaux" | head -40
      else echo "    (aucun identifiant lisible : fin de la sortie de pytest ci-dessous)"; tail -15 "$TMP/res/$nom.candidat.txt" | sed 's/^/    /'; fi
      grep -E '^(FAILED|ERROR) ' "$TMP/res/$nom.candidat.txt" | grep -F -f <(grep . "$TMP/res/$nom.nouveaux" || echo '\0') | head -40 | cut -c1-260 | sed 's/^/    /'
      ;;
    echec_present)
      echo "--- $nom : échecs déjà présents avec la copie figée"
      grep -E '^(FAILED|ERROR) ' "$TMP/res/$nom.candidat.txt" | head -20 | cut -c1-260 | sed 's/^/    /'
      [ -s "$TMP/res/$nom.echecs-candidat" ] || tail -15 "$TMP/res/$nom.candidat.txt" | sed 's/^/    /'
      ;;
  esac
done
echo "Bilan : $N_OK réussie(s), $N_CAND en échec dû au candidat, $N_PRES en échec déjà présent, $N_NON non essayée(s)"
echo "Durée totale : $(( $(date +%s) - DEBUT )) s"
exit "$RETOUR"
