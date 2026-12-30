#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Construit le wheel de ksocle (dist/ksocle-<version>-py3-none-any.whl) avec la seule bibliothèque standard,
de façon reproductible : fichiers triés, dates fixes (SOURCE_DATE_EPOCH, défaut 2026-01-01), droits 0644. Deux
constructions du même arbre donnent le même fichier, octet pour octet (même sha256 dans toutes les applis).

Avant : ksocle/appliance/essais.json (empreintes des essais communs) est mis à jour.
Contenu : le paquet ksocle/ (code Python, web/, page_setup/ avec ses sources Rust), plus LICENSE dans .dist-info. Aucun __pycache__.
Usage : python3 tools/construire-wheel.py   → affiche le chemin et le sha256, écrit dist/SHA256SUMS.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import sys
import time
import zipfile
from pathlib import Path

ICI = Path(__file__).resolve().parents[1]
DATE = time.gmtime(int(os.environ.get('SOURCE_DATE_EPOCH', '1767225600')))[:6]   # 2026-01-01 00:00:00 UTC

DEPENDANCES = ['cryptography>=38']
EXTRAS = {
    'zstd': ['zstandard>=0.19'],
    'qr': ['qrcode>=7'],
    'python': ['smbprotocol>=1.10', 'paramiko>=3'],
    'admin': ['fastapi>=0.100', 'httpx>=0.24', 'PyJWT[crypto]>=2.6', 'ldap3>=2.9', 'qrcode>=7', 'PyYAML>=6',
              'zstandard>=0.19', 'smbprotocol>=1.10', 'paramiko>=3'],
}


def version() -> str:
    m = re.search(r"^__version__ = '([0-9.]+)'", (ICI / 'ksocle' / '__init__.py').read_text(), re.M)
    return m.group(1)


def fichiers() -> list[Path]:
    res = []
    hors = {ICI / 'ksocle/page_setup/tests', ICI / 'ksocle/page_setup/target'}         # essais et compilation du module Rust
    for p in sorted((ICI / 'ksocle').rglob('*')):
        if hors & set(p.parents):
            continue
        if p.is_file() and '__pycache__' not in p.parts and not p.name.endswith(('.pyc', '.pyo')):
            res.append(p)
    return res


def metadata(v: str) -> str:
    resume = (ICI / 'README.md').read_text(encoding='utf-8')
    lignes = ['Metadata-Version: 2.1', 'Name: ksocle', f'Version: {v}',
              'Summary: Common library of the k* apps: .kbak application backup, SMB/NFS/SFTP destinations, TOTP, '
              'updates, About, Ports, shared light/dark FR/EN screens',
              'Project-URL: Source, https://github.com/komavil/ksocle-immuable-app', 'Author: Gregory Roche', 'License: AGPL-3.0-or-later',
              'Classifier: License :: OSI Approved :: GNU Affero General Public License v3 or later (AGPLv3+)',
              'Classifier: Programming Language :: Python :: 3', 'Requires-Python: >=3.11']
    lignes += [f'Requires-Dist: {d}' for d in DEPENDANCES]
    for e, deps in EXTRAS.items():
        lignes.append(f'Provides-Extra: {e}')
        lignes += [f'Requires-Dist: {d}; extra == "{e}"' for d in deps]
    lignes += ['Description-Content-Type: text/markdown', '', resume]
    return '\n'.join(lignes)


def hachage(d: bytes) -> str:
    return 'sha256=' + base64.urlsafe_b64encode(hashlib.sha256(d).digest()).decode().rstrip('=')


def essais() -> None:
    """Empreintes des essais communs des appliances : le contrôle d'une appli les connaît sans les embarquer."""
    d = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted((ICI / 'essais' / 'appliance').glob('*.py'))}
    (ICI / 'ksocle' / 'appliance' / 'essais.json').write_text(json.dumps(d, indent=1) + '\n', encoding='utf-8')


def construire() -> Path:
    v = version()
    essais()
    info = f'ksocle-{v}.dist-info'
    sortie = ICI / 'dist' / f'ksocle-{v}-py3-none-any.whl'
    sortie.parent.mkdir(exist_ok=True)
    membres: list[tuple[str, bytes]] = []
    for p in fichiers():
        membres.append((p.relative_to(ICI).as_posix(), p.read_bytes()))
    membres.append((f'{info}/METADATA', metadata(v).encode('utf-8')))
    membres.append((f'{info}/WHEEL', b'Wheel-Version: 1.0\nGenerator: ksocle tools/construire-wheel.py\n'
                                     b'Root-Is-Purelib: true\nTag: py3-none-any\n'))
    membres.append((f'{info}/top_level.txt', b'ksocle\n'))
    membres.append((f'{info}/LICENSE', (ICI / 'LICENSE').read_bytes()))
    record = ''.join(f'{n},{hachage(d)},{len(d)}\n' for n, d in membres) + f'{info}/RECORD,,\n'
    membres.append((f'{info}/RECORD', record.encode()))
    tmp = sortie.with_suffix('.partiel')
    with zipfile.ZipFile(tmp, 'w', zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for n, d in membres:
            zi = zipfile.ZipInfo(n, DATE)
            zi.external_attr = 0o100644 << 16
            zi.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(zi, d)
    os.replace(tmp, sortie)
    h = hashlib.sha256(sortie.read_bytes()).hexdigest()
    (sortie.parent / 'SHA256SUMS').write_text(f'{h}  {sortie.name}\n')
    return sortie


if __name__ == '__main__':
    w = construire()
    print(w.relative_to(ICI), hashlib.sha256(w.read_bytes()).hexdigest())
    sys.exit(0)
