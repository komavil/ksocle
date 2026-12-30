#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Fabrique les fichiers .kbak de référence de tests/donnees/ avec les implémentations publiées AVANT ksocle
(une par lignée), pour le test de lecture croisée entre les applis et entre les versions (tests/test_croise.py).

Chaque implémentation est extraite du dépôt de l'appli à son tag publié (git show <tag>:<fichier>), jamais de
l'arbre de travail, puis importée dans un sous-processus avec le dossier extrait en tête de sys.path. Contenu
identique pour toutes : data/a.json, data/sous/b.bin (2 Mio + 7 octets, plusieurs blocs), data/base.sqlite (table t,
300 lignes) ; phrase « phrase de test ksocle ». Résultat : tests/donnees/<app>-<version>.kbak + references.json
(sha256 attendu de chaque élément).

Usage : python3 tools/fabriquer-references.py <racine du workspace>   (à relancer seulement pour ajouter une lignée)
"""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
from pathlib import Path

ICI = Path(__file__).resolve().parents[1]
SORTIE = ICI / 'tests' / 'donnees'
PHRASE = 'phrase de test ksocle'

# (appli, version, dépôt, tag, fichiers à extraire (chemin dans le dépôt → chemin du module), code de fabrication)
LIGNEES = [
    ('kbmc', '0.4.2', 'kbmc', 'v0.4.2', {'kbmc/appbackup.py': 'ref/appbackup.py'}, '''
import ref.appbackup as ab
info = ab.creer(SORTIE, appli='kbmc', version='0.4.2', hote='ref-kbmc', phrase=PHRASE, dossier=SRC)
'''),
    ('kyslog', '1.6.2', 'kyslog', 'v1.6.2', {'site/app/socle/kbak.py': 'ref/kbak.py',
                                             'site/app/socle/messages.py': 'ref/messages.py'}, '''
import time
from pathlib import Path
import ref.kbak as k
t = time.time()
meta = {"app": "kyslog", "version": "1.6.2", "created": k.horodatage(t), "host": "ref-kyslog"}
el = [("data/" + r, Path(SRC) / r) for r in FICHIERS]
man = dict(meta, files=[{"path": n, "size": p.stat().st_size, "sha256": k.sha256_fichier(p)} for n, p in el])
a = Path(SORTIE + ".tar.zst")
k.ecrire_archive(a, man, el, t)
with open(SORTIE, "wb") as f:
    k.chiffrer(a, f, meta, PHRASE)
a.unlink()
'''),
    ('kastel', '0.4.0', 'kastel', 'v0.4.0', None, '''
import os, shutil, sys
sys.path.insert(0, os.path.join(DEPOT, 'server'))
from kastel import appbackup as ab
r = os.path.join(TMP, 'racine')
shutil.copytree(SRC, os.path.join(r, 'data'))
ab.ecrire(SORTIE, r, PHRASE, hote='ref-kastel', version='0.4.0')
'''),
    ('kvcp', '1.1.7', 'kstore-vcenter', 'v1.1.7', None, '''
import os, sys
sys.path.insert(0, os.path.join(DEPOT, 'server'))
from kvcp import appbackup as ab
el = [("data/" + r, open(os.path.join(SRC, r), "rb").read()) for r in FICHIERS]
open(SORTIE, "wb").write(ab.creer(el, PHRASE, app="kvcp", version="1.1.7", host="ref-kvcp"))
'''),
    ('kstore', '1.7.8', 'kstore', 'v1.7.8', None, '''
import os, shutil, sys
sys.path.insert(0, DEPOT)
from kstore import appbackup as ab
r = os.path.join(TMP, 'racine')
shutil.copytree(SRC, os.path.join(r, 'etc', 'kstore'))
data, _ = ab.creer(PHRASE, racine=r, entete={'version': '1.7.8', 'host': 'ref-kstore'})
open(SORTIE, "wb").write(data)
'''),
]

FICHIERS = ['a.json', 'sous/b.bin', 'base.sqlite']


def contenu(dossier: Path) -> dict:
    (dossier / 'sous').mkdir(parents=True)
    (dossier / 'a.json').write_text('{"ksocle": "référence", "n": 1}', encoding='utf-8')
    (dossier / 'sous' / 'b.bin').write_bytes(hashlib.sha256(b'graine').digest() * (65536 + 1) + b'1234567')
    c = sqlite3.connect(dossier / 'base.sqlite')
    c.execute('CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT)')
    c.executemany('INSERT INTO t(v) VALUES (?)', [(f'ligne {i}',) for i in range(300)])
    c.commit()
    c.close()
    return {r: hashlib.sha256((dossier / r).read_bytes()).hexdigest() for r in FICHIERS}


def git_tree(depot: Path, tag: str, cible: Path):
    """Arbre complet du dépôt au tag (git archive), pour les lignées qui importent leur paquet."""
    cible.mkdir(parents=True)
    a = subprocess.run(['git', '-C', str(depot), 'archive', tag], capture_output=True, check=True).stdout
    subprocess.run(['tar', 'x', '-C', str(cible)], input=a, check=True)


def main(workspace: Path):
    SORTIE.mkdir(parents=True, exist_ok=True)
    refs = {}
    for app, version, depot, tag, fichiers, code in LIGNEES:
        with tempfile.TemporaryDirectory(prefix='ksocle-ref-') as t:
            t = Path(t)
            src = t / 'src'
            attendus = contenu(src)
            d = workspace / depot
            if fichiers:
                arbre = t / 'mod'
                (arbre / 'ref').mkdir(parents=True)
                (arbre / 'ref' / '__init__.py').write_text('')
                for chemin, dest in fichiers.items():
                    txt = subprocess.run(['git', '-C', str(d), 'show', f'{tag}:{chemin}'], capture_output=True,
                                         check=True).stdout
                    (arbre / dest).write_bytes(txt)
                depot_x = str(arbre)
            else:
                arbre = t / 'depot'
                git_tree(d, tag, arbre)
                depot_x = str(arbre)
            sortie = SORTIE / f'{app}-{version}.kbak'
            prog = (f'import sys; sys.path.insert(0, {str(arbre)!r})\nDEPOT={depot_x!r}\nTMP={str(t)!r}\n'
                    f'SRC={str(src)!r}\nSORTIE={str(sortie)!r}\nPHRASE={PHRASE!r}\nFICHIERS={FICHIERS!r}\n' + code)
            subprocess.run([sys.executable, '-c', prog], check=True, cwd=str(t))
            # kstore range les fichiers sous data/etc/kstore/ ; kastel et kvcp sous data/
            prefixe = 'etc/kstore/' if app == 'kstore' else ''
            refs[sortie.name] = {'app': app, 'version': version, 'tag': f'{depot} {tag}',
                                 'elements': {prefixe + r: h for r, h in attendus.items()}}
            print(sortie.relative_to(ICI), os.path.getsize(sortie))
    (SORTIE / 'references.json').write_text(json.dumps({'phrase': PHRASE, 'fichiers': refs}, indent=1,
                                                       ensure_ascii=False) + '\n', encoding='utf-8')


if __name__ == '__main__':
    main(Path(sys.argv[1]).resolve())
