# SPDX-License-Identifier: AGPL-3.0-or-later
"""Numéro à suffixe (0.0.1-alpha), remise à zéro des numéros (sauvegardes d'avant reprises), adresse des publications."""
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

from ksocle import aide, conteneur, kbak, maj
from ksocle.admin import maj as amaj
from ksocle.admin.sauvegarde import Sauvegarde
from ksocle.erreurs import ErreurSauvegarde
from ksocle.version import GENERATION, cle

ICI = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ICI / 'ksocle-maj'))
from ksocle_maj import service  # noqa: E402

ORDRE = ['0.0.1-alpha', '0.0.1-beta', '0.0.1-rc', '0.0.1', '0.0.2-alpha', '0.0.2', '0.0.10', '1.9.1']
ANCIEN = 'gregoryroche' + 'virt'


@pytest.mark.parametrize('f', [cle, maj.cle_version, amaj.version_tuple, kbak.version_tuple, service.cle])
def test_ordre(f):
    c = [f(v) for v in ORDRE]
    assert c == sorted(c) and len(set(c)) == len(c)


def test_version_prefixee_et_illisible():
    assert cle('v0.0.1-alpha') == cle('0.0.1-alpha') and cle('') == cle('x') == (0,) < cle('0.0.1-alpha')
    assert cle('1.7') < cle('1.7.1')


@pytest.mark.parametrize('installee, publiee, dispo', [('0.0.1-alpha', '0.0.1', True), ('0.0.1-alpha', '0.0.2-alpha', True),
                                                      ('0.0.1-alpha', '0.0.1-alpha', False), ('0.0.1', '0.0.1-alpha', False),
                                                      ('1.9.1', '0.0.1-alpha', False)])
def test_maj_proposee(installee, publiee, dispo):
    assert maj.plus_recente(publiee, installee) is dispo
    assert (amaj.version_tuple('v' + publiee) > amaj.version_tuple(installee)) is dispo


def test_release_a_suffixe_lue(monkeypatch):
    monkeypatch.setattr(maj, '_get', lambda *a, **k: json.dumps({'tag_name': 'v0.0.1-alpha', 'assets': []}).encode())
    assert maj.derniere({'type': 'github', 'depot': 'komavil/essai'})['version'] == '0.0.1-alpha'
    monkeypatch.setattr(maj, '_get', lambda *a, **k: json.dumps({'tag_name': 'v0.0.1-perso', 'assets': []}).encode())
    with pytest.raises(maj.ErreurMaj):
        maj.derniere({'type': 'github', 'depot': 'komavil/essai'})


def test_image_docker():
    for m in (conteneur.SEMVER, service.SEMVER):
        assert m.match('0.0.1-alpha') and not m.match('0.0.1-alpha.1') and not m.match('0.0.1-') and not m.match('0.0.1-alpha\n')
    with pytest.raises(service.Refus):
        service.cle('0.0.1-perso')


# ------------------------------------------------------------------ sauvegardes
def _entete(tmp, version, generation=None):
    f = tmp / 'a.kbak'
    d = tmp / 'd'
    d.mkdir(exist_ok=True)
    (d / 'x').write_text('x')
    kbak.creer(str(f), appli='essai', version=version, hote='h', phrase='phrase de test longue', dossier=str(d))
    e = kbak.lire_entete(str(f))
    if generation is None:
        e.pop('generation')
    else:
        e['generation'] = generation
    return e


def test_sauvegarde_porte_la_generation(tmp_path):
    f = _entete(tmp_path, '0.0.1-alpha', GENERATION)
    assert GENERATION == 1 and kbak.lire_entete(str(tmp_path / 'a.kbak'))['generation'] == 1
    kbak.verifier_compatibilite(f, 'essai', '0.0.1-alpha')
    kbak.verifier_compatibilite(f, 'essai', '0.0.1')


@pytest.mark.parametrize('version', ['1.9.1', '0.5.0', '0.0.1'])
def test_sauvegarde_davant_la_remise_a_zero_acceptee(tmp_path, version):
    kbak.verifier_compatibilite(_entete(tmp_path, version), 'essai', '0.0.1-alpha')


def test_sauvegarde_plus_recente_refusee(tmp_path):
    for e in (_entete(tmp_path, '0.0.2-alpha', 1), _entete(tmp_path, '0.0.1', 1), _entete(tmp_path, '1.9.1', 1),
              _entete(tmp_path, '0.0.1-alpha', 2)):
        with pytest.raises(ErreurSauvegarde) as x:
            kbak.verifier_compatibilite(e, 'essai', '0.0.1-alpha')
        assert x.value.code == 'version'
    with pytest.raises(ErreurSauvegarde) as x:
        kbak.verifier_compatibilite(_entete(tmp_path, '1.9.1'), 'autre', '0.0.1-alpha')
    assert x.value.code == 'appli'


@pytest.mark.parametrize('g', ['1', True, -1, 1.0, None, [1]])
def test_generation_mal_formee(tmp_path, g):
    _entete(tmp_path, '0.0.1-alpha', 1)
    f = tmp_path / 'a.kbak'
    magie, ligne, reste = f.read_bytes().split(b'\n', 2)
    f.write_bytes(b'\n'.join([magie, json.dumps(json.loads(ligne) | {'generation': g}).encode(), reste]))
    with pytest.raises(ErreurSauvegarde) as x:
        kbak.lire_entete(str(f))
    assert x.value.code == 'entete'


def test_generation_authentifiee(tmp_path):
    """Retirer la génération de l'en-tête (pour faire passer un fichier plus récent) casse l'étiquette."""
    _entete(tmp_path, '0.0.2', 1)
    f = tmp_path / 'a.kbak'
    f.write_bytes(f.read_bytes().replace(b'"generation":1,', b'', 1))
    with pytest.raises(ErreurSauvegarde) as x:
        kbak.dechiffrer(str(f), 'phrase de test longue', str(tmp_path / 's'))
    assert x.value.code == 'phrase'


def test_liste_de_la_destination():
    s = Sauvegarde.__new__(Sauvegarde)
    s.nom = 'essai'
    l = s._trier([{'nom': 'essai-h-20261229-100000-v0.0.1-alpha.kbak'}, {'nom': 'essai-h-01-20261228-100000-v1.9.1.kbak'}])
    assert [x['version'] for x in l] == ['0.0.1-alpha', '1.9.1'] and all(x['date'] for x in l)


# ------------------------------------------------------------------ adresse
class Stock:
    def __init__(self, s):
        self.s = s

    def reglage(self, n, d=None):
        return self.s if n == 'maj_source' else d


@pytest.mark.parametrize('garde, attendu', [
    (f'{ANCIEN}/essai', 'komavil/essai'),              # ancienne valeur par défaut, enregistrée ou restaurée
    (f'{ANCIEN}/autre', f'{ANCIEN}/autre'),            # choisi par l'administrateur
    ('miroir/essai', 'miroir/essai')])
def test_ancienne_source_par_defaut(garde, attendu):
    m = amaj.Maj('0.0.1-alpha', 'komavil/essai', 'essai', Stock({'type': 'github', 'depot': garde}))
    assert m.source()['depot'] == attendu and m.resume()['source']['depot'] == attendu


def test_source_non_github_gardee():
    s = {'type': 'gitlab', 'depot': f'{ANCIEN}/essai', 'url': 'https://git.exemple.org', 'projet': 'a/essai'}
    m = amaj.Maj('0.0.1-alpha', 'komavil/essai', 'essai', Stock(s))
    assert m.source() | {'depot': ''} == s | {'depot': ''}
    m = amaj.Maj('0.0.1-alpha', 'miroir/essai', 'essai', Stock({'type': 'github', 'depot': f'{ANCIEN}/essai'}))
    assert m.source()['depot'] == f'{ANCIEN}/essai'         # appli réglée sur un autre dépôt : rien n'est supposé


def test_adresses_par_defaut():
    assert aide.liens_aide('essai', 'fr')['site'] == 'https://github.com/komavil/essai'
    assert amaj.Maj('0.0.1', 'komavil/essai', 'essai').a_propos()['url_ksocle'] == 'https://github.com/komavil/ksocle-immuable-app'


# ksocle/version.py : reconnaît l'ancienne valeur par défaut dans une base ou une sauvegarde
EXCEPTIONS = {'ksocle/version.py': 1}


def test_ancienne_adresse_absente():
    r = subprocess.run(['git', '-C', str(ICI), 'ls-files', '-co', '--exclude-standard'], capture_output=True, text=True, check=True)
    n = {}
    for f in r.stdout.splitlines():
        if (ICI / f).is_file() and not f.startswith('docs/interne/'):      # historique, jamais publié
            c = len(re.findall(ANCIEN, (ICI / f).read_bytes().decode('utf-8', 'ignore')))
            if c:
                n[f] = c
    assert n == EXCEPTIONS
