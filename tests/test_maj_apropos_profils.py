# SPDX-License-Identifier: AGPL-3.0-or-later
"""ksocle.maj (versions, paquet de mise à jour), ksocle.apropos, profils local / client."""
import hashlib
import io
import tarfile

import pytest

import ksocle
from ksocle import apropos, maj


def test_versions():
    assert maj.cle_version('v1.10.0') > maj.cle_version('1.9.9') and maj.cle_version('x') == (0,)
    assert maj.plus_recente('0.5.0', '0.4.2') and not maj.plus_recente('0.4.2', '0.4.2')


def _paquet(fichiers: dict, sommes: bool = True, faux: str | None = None) -> bytes:
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode='w:gz') as t:
        lignes = []
        for n, d in fichiers.items():
            ti = tarfile.TarInfo(n)
            ti.size = len(d)
            t.addfile(ti, io.BytesIO(d))
            lignes.append(f'{hashlib.sha256(d if n != faux else b"x").hexdigest()}  {n}')
        if sommes:
            s = ('\n'.join(lignes) + '\n').encode()
            ti = tarfile.TarInfo('SHA256SUMS')
            ti.size = len(s)
            t.addfile(ti, io.BytesIO(s))
    return b.getvalue()


def test_controler_paquet():
    f = {'kastel/VERSION': b'0.5.0\n', 'kastel/a.py': b'print(1)'}
    assert maj.controler_paquet(_paquet(f), 'kastel', 'kastel/VERSION', 'kastel-0.5.0.kastel',
                                r'kastel-(\d+\.\d+\.\d+)\.kastel') == '0.5.0'
    with pytest.raises(maj.ErreurMaj):
        maj.controler_paquet(_paquet(f), 'kastel', 'kastel/VERSION', 'kastel-0.6.0.kastel',
                             r'kastel-(\d+\.\d+\.\d+)\.kastel')
    with pytest.raises(maj.ErreurMaj):
        maj.controler_paquet(_paquet(f, faux='kastel/a.py'), 'kastel', 'kastel/VERSION')
    with pytest.raises(maj.ErreurMaj):
        maj.controler_paquet(_paquet(dict(f, **{'../evade': b''})), 'kastel', 'kastel/VERSION')
    with pytest.raises(maj.ErreurMaj):
        maj.controler_paquet(_paquet(f, sommes=False), 'kastel', 'kastel/VERSION')
    assert maj.controler_paquet(_paquet(f, sommes=False), 'kastel', 'kastel/VERSION', sommes=False) == '0.5.0'


def test_source_refusee():
    with pytest.raises(maj.ErreurMaj):
        maj.derniere({'type': 'github', 'depot': 'pas un dépôt'})
    with pytest.raises(maj.ErreurMaj):
        maj.derniere({'type': 'fichier'})
    with pytest.raises(maj.ErreurMaj):
        maj._get('file:///etc/passwd')


def test_apropos():
    d = apropos.donnees('kbmc', '0.5.0', depot='https://github.com/exemple/kbmc')
    assert d['auteurs'] == ['Gregory Roche', 'Claude Code'] and d['licence'] == 'AGPL-3.0-or-later'
    assert d['releases'] == 'https://github.com/exemple/kbmc/releases' and d['ksocle'] == ksocle.__version__
    assert 'kbmc a été écrit' in d['slogan']['fr'][1] and 'kbmc was written' in d['slogan']['en'][1]


def test_profils():
    assert 'admin' in ksocle.modules('local') and 'admin' not in ksocle.modules('client')
    ksocle.exiger('local', 'admin')
    with pytest.raises(ksocle.ErreurProfil):
        ksocle.exiger('client', 'admin')
    with pytest.raises(ksocle.ErreurProfil):
        ksocle.modules('autre')
    import os
    assert os.path.isfile(os.path.join(ksocle.chemin_web(), 'ports-view.js'))


def test_integrite(tmp_path):
    import subprocess
    import sys
    from pathlib import Path
    ici = Path(__file__).resolve().parents[1]
    assert ksocle.integrite()['ok'] is None                       # arbre de développement : pas de RECORD
    subprocess.run([sys.executable, str(ici / 'tools' / 'construire-wheel.py')], check=True, capture_output=True)
    v = tmp_path / 'appli' / '_vendor'
    r = subprocess.run([sys.executable, str(ici / 'tools' / 'integrer.py'), str(v)], capture_output=True, text=True)
    assert r.returncode == 0 and ' OK' in r.stdout, r.stdout + r.stderr
    assert (v / 'KSOCLE').read_text().startswith(f'ksocle-{ksocle.__version__}-py3-none-any.whl')
    (v / 'ksocle' / 'kbak.py').write_text((v / 'ksocle' / 'kbak.py').read_text() + '\n# modifié\n')
    (v / 'ksocle' / 'ajout.py').write_text('')
    r = subprocess.run([sys.executable, str(ici / 'tools' / 'integrer.py'), '--verifier', str(v)],
                       capture_output=True, text=True)
    assert r.returncode == 1 and 'ksocle/kbak.py' in r.stdout and 'ksocle/ajout.py' in r.stdout


def test_a_propos_du_socle_porte_la_version_de_ksocle():
    """« À propos » des applis en conteneur (ksocle.admin) : version de la bibliothèque commune et lien (0.3.0)."""
    import os
    import ksocle
    from ksocle.admin.maj import Maj
    ap = Maj("1.0.0", "o/appli-de-test", "appli-de-test").a_propos()
    assert ap["ksocle"] == ksocle.__version__ and ap["url_ksocle"] == "https://github.com/komavil/ksocle-immuable-app"
    js = open(os.path.join(ksocle.chemin_web(), "socle", "socle.js"), encoding="utf-8").read()
    assert "ap.ksocle" in js and "apropos.ksocle" in js
    i18n = open(os.path.join(ksocle.chemin_web(), "socle", "i18n.js"), encoding="utf-8").read()
    assert i18n.count('"apropos.ksocle"') == 2
