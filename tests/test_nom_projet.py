# SPDX-License-Identifier: AGPL-3.0-or-later
"""Nom public du projet et adresses de dépôt : les anciennes adresses ne reviennent nulle part."""
import re
import subprocess
from pathlib import Path

from ksocle.version import PROJET, PROPRIETAIRE

RACINE = Path(__file__).resolve().parents[1]
# « ksocle-maj » (image), « ksocle-immuable-app » et « socle-immuable-debian » continuent par un tiret : permis
ANCIENNE = re.compile(r'\b(?:komavil|gregory' + r'rochevirt)/(?:ksocle|socle-immuable)(?![\w-])', re.I)


def test_motif():
    for x in ('ksocle', 'ksocle/releases', 'ksocle.git', 'socle-immuable', 'socle-immuable/'):
        assert ANCIENNE.search('https://github.com/komavil/' + x), x
    for x in ('ksocle-immuable-app', 'socle-immuable-debian', 'ksocle-maj:0.1.1'):
        assert not ANCIENNE.search('https://github.com/komavil/' + x), x


def test_aucune_ancienne_adresse():
    suivis = subprocess.run(['git', 'ls-files', '-co', '--exclude-standard'], cwd=RACINE, capture_output=True, text=True).stdout.split('\n')
    fichiers = [RACINE / x for x in suivis if x] or [p for p in RACINE.rglob('*') if p.is_file()]
    fautes = []
    for p in fichiers:
        if not p.is_file() or p == Path(__file__).resolve() or 'dist' in p.relative_to(RACINE).parts:
            continue
        t = p.read_bytes().decode('utf-8', 'ignore')
        fautes += [f'{p.relative_to(RACINE)} : {x[0]}' for x in ANCIENNE.finditer(t)]
    assert not fautes, fautes


def test_nom_affiche():
    assert f'{PROPRIETAIRE}/{PROJET}' == 'komavil/ksocle-immuable-app'
    web = RACINE / 'ksocle' / 'web'
    assert f"'{PROJET} ' + ap.ksocle" in (web / 'socle' / 'socle.js').read_text()
    assert (web / 'appliance' / 'immuable.js').read_text().count(f"'im.ksocle': '{PROJET} {{v}}'") == 2
    for f in ('README.md', 'README.fr.md'):
        assert (RACINE / f).read_text().startswith(f'# {PROJET}\n')
    assert (RACINE / 'CHANGELOG.md').read_text().startswith(f'# Changelog — {PROJET}\n')
