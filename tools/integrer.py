#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Fige ksocle dans une appli : extrait le wheel construit (dist/ksocle-<v>-py3-none-any.whl) dans le dossier
`_vendor/` du paquet Python de l'appli, après avoir retiré la version précédente.

    python3 tools/integrer.py <appli>/<paquet>/_vendor            # intégrer la version construite
    python3 tools/integrer.py --verifier <appli>/<paquet>/_vendor  # contrôler la copie (RECORD du wheel)
    python3 tools/integrer.py <appli>/<paquet>/_vendor --essais <appli>/appliance/tests/commun
                                                              # et poser les essais communs des appliances

Résultat (versionné dans le dépôt de l'appli) : `_vendor/ksocle/` (le paquet), `_vendor/ksocle-<v>.dist-info/`
(METADATA, LICENSE, RECORD : sha256 de chaque fichier) et `_vendor/KSOCLE` (nom et sha256 du wheel d'origine).
Le paquet de l'appli place `_vendor/` en tête de sys.path dans son __init__.py (voir docs/integration.md) : même
code en test, en développement, dans l'OVA / ISO, dans l'archive de mise à jour et dans l'image de conteneur, sans
pip ni réseau. Contrôle d'intégrité dans les tests de l'appli : `ksocle.integrite()`.
"""
from __future__ import annotations

import hashlib
import shutil
import sys
import zipfile
from pathlib import Path

ICI = Path(__file__).resolve().parents[1]


def wheel() -> Path:
    """Wheel de la version de l'arbre (ksocle/__init__.py), construit par tools/construire-wheel.py."""
    import re
    v = re.search(r"^__version__ = '([0-9.]+)'", (ICI / 'ksocle' / '__init__.py').read_text(), re.M).group(1)
    w = ICI / 'dist' / f'ksocle-{v}-py3-none-any.whl'
    if not w.is_file():
        sys.exit(f'{w.name} absent de dist/ : construire le wheel d\'abord (tools/construire-wheel.py)')
    return w


def integrer(cible: Path) -> int:
    w = wheel()
    if cible.name != '_vendor':
        sys.exit(f'{cible} : le dossier cible doit s\'appeler _vendor')
    cible.mkdir(parents=True, exist_ok=True)
    shutil.rmtree(cible / 'ksocle', ignore_errors=True)
    for ancien in cible.glob('ksocle-*.dist-info'):
        shutil.rmtree(ancien)
    with zipfile.ZipFile(w) as z:
        z.extractall(cible)
    h = hashlib.sha256(w.read_bytes()).hexdigest()
    (cible / 'KSOCLE').write_text(
        f'{w.name}\nsha256 {h}\n'
        'Copie figée de ksocle-immuable-app (bibliothèque commune des applis, paquet Python ksocle), extraite du wheel ci-dessus par tools/integrer.py.\n'
        'Ne pas modifier ici : corriger ksocle, publier une nouvelle version, relancer tools/integrer.py.\n',
        encoding='utf-8')
    print(f'{cible} : {w.name} {h}')
    return verifier(cible)


def essais(vendor: Path, cible: Path) -> int:
    """Essais communs des appliances (essais/appliance), ceux dont la copie figée porte les empreintes ; le dossier ne
    contient qu'eux. Hors du wheel : rien de tout cela ne part dans une image."""
    if cible.name != 'commun':
        sys.exit(f'{cible} : le dossier des essais communs doit s\'appeler commun')
    shutil.rmtree(cible, ignore_errors=True)
    cible.mkdir(parents=True)
    n = 0
    import json
    attendus = json.loads((vendor / 'ksocle' / 'appliance' / 'essais.json').read_text())
    for p in sorted((ICI / 'essais' / 'appliance').glob('*.py')):
        if attendus.get(p.name) != hashlib.sha256(p.read_bytes()).hexdigest():
            sys.exit(f'{p.name} : différent de l\'empreinte du wheel (relancer tools/construire-wheel.py)')
        shutil.copyfile(p, cible / p.name)
        n += 1
    print(f'{cible} : {n} fichiers d\'essais communs')
    return 0 if n else 1


def verifier(cible: Path) -> int:
    sys.path.insert(0, str(cible))
    for m in [m for m in sys.modules if m == 'ksocle' or m.startswith('ksocle.')]:
        del sys.modules[m]
    import ksocle
    r = ksocle.integrite()
    print(f'{cible} : ksocle {ksocle.__version__} {"OK" if r["ok"] else "ÉCARTS " + str(r["ecarts"])}')
    sys.path.remove(str(cible))
    return 0 if r['ok'] else 1


if __name__ == '__main__':
    a = sys.argv[1:]
    if a and a[0] == '--verifier':
        sys.exit(max([verifier(Path(x).resolve()) for x in a[1:]] or [1]))
    if '--essais' in a:
        if len(a) != 3 or a[1] != '--essais':
            sys.exit(__doc__)
        v = Path(a[0]).resolve()
        sys.exit(integrer(v) or essais(v, Path(a[2]).resolve()))
    if not a:
        sys.exit(__doc__)
    sys.exit(max(integrer(Path(x).resolve()) for x in a))
