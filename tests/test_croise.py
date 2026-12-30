# SPDX-License-Identifier: AGPL-3.0-or-later
"""Lecture croisée des fichiers .kbak entre les applis et entre les versions.

1. Les fichiers de tests/donnees/ (écrits par kbmc 0.4.2, kyslog 1.6.2, kastel 0.4.0, kstore-vcenter 1.1.7,
   kstore 1.7.8 : implémentations publiées avant ksocle) sont lus par ksocle, contenu identique à l'octet.
2. Un fichier écrit par ksocle est lu par les deux implémentations de référence figées (tests/references/) ; depuis
   ksocle 0.5.0 (scrypt N=2^18), la référence kyslog 1.6.2, qui n'admet que N=2^15, refuse un fichier neuf (une
   version plus ancienne de l'appli le refuse déjà par son numéro de version) et lit un fichier écrit en N=2^15.
3. Un fichier écrit par chaque référence figée est lu par ksocle (fabriqué à l'exécution).
"""
import hashlib
import json
import os
import sys
import time
from pathlib import Path

import pytest

from ksocle import kbak

ICI = Path(__file__).resolve().parent
sys.path.insert(0, str(ICI))
from references import kbmc_0_4_2 as ref_kbmc  # noqa: E402
from references import kyslog_1_6_2_kbak as ref_kyslog  # noqa: E402

DONNEES = ICI / 'donnees'
REFS = json.loads((DONNEES / 'references.json').read_text(encoding='utf-8'))
PHRASE = REFS['phrase']


@pytest.mark.parametrize('nom', sorted(REFS['fichiers']))
def test_fichiers_historiques_lus(nom, tmp_path):
    r = REFS['fichiers'][nom]
    chemin = str(DONNEES / nom)
    e = kbak.lire_entete(chemin)
    assert e['app'] == r['app'] and e['version'] == r['version']
    kbak.verifier_compatibilite(e, r['app'], r['version'])          # même version : accepté
    # vrai fichier d'une version publiée avant la remise à zéro des numéros : repris par 0.0.1-alpha
    assert 'generation' not in e
    kbak.verifier_compatibilite(e, r['app'], '0.0.1-alpha')
    with pytest.raises(kbak.ErreurSauvegarde):                       # même numéro, mais écrit depuis la remise à zéro : refusé
        kbak.verifier_compatibilite(e | {'generation': 1}, r['app'], '0.0.1-alpha')
    entete, manifest = kbak.ouvrir(chemin, PHRASE, str(tmp_path / 'o'))
    vus = {el['chemin']: el['sha256'] for el in manifest['elements']}
    for rel, h in r['elements'].items():
        assert vus.get(rel) == h, rel
        assert hashlib.sha256((tmp_path / 'o' / rel).read_bytes()).hexdigest() == h
    o = kbak.ouvrir_octets((DONNEES / nom).read_bytes(), PHRASE, app=r['app'], version_installee='99.0.0')
    assert {k[5:]: hashlib.sha256(v).hexdigest() for k, v in o['elements'].items()} == vus
    with pytest.raises(kbak.ErreurSauvegarde) as x:
        kbak.ouvrir(chemin, 'pas la bonne phrase', str(tmp_path / 'p'))
    assert x.value.code == 'phrase'


def _source(d: Path) -> dict:
    (d / 'etc').mkdir(parents=True)
    (d / 'etc' / 'conf.json').write_text('{"a": 1}')
    (d / 'gros.bin').write_bytes(os.urandom(kbak.BLOC * 2 + 11))
    return {r: hashlib.sha256((d / r).read_bytes()).hexdigest() for r in ('etc/conf.json', 'gros.bin')}


def test_ksocle_lu_par_reference_kbmc(tmp_path):
    attendus = _source(tmp_path / 's')
    f = str(tmp_path / 'k.kbak')
    kbak.creer(f, appli='kbmc', version='0.5.0', hote='h', phrase='phrase de passe 1234', dossier=str(tmp_path / 's'))
    _, m = ref_kbmc.ouvrir(f, 'phrase de passe 1234', str(tmp_path / 'o'))
    assert {e['chemin']: e['sha256'] for e in m['elements']} == attendus


def test_ksocle_neuf_refuse_par_reference_kyslog(tmp_path):
    _source(tmp_path / 's')
    f = tmp_path / 'k.kbak'
    kbak.creer(str(f), appli='kyslog', version='1.7.0', hote='h', phrase='phrase de passe 1234',
               dossier=str(tmp_path / 's'))
    with open(f, 'rb') as x, pytest.raises(Exception):
        ref_kyslog.controler_entete(ref_kyslog.lire_entete(x)[0], 'kyslog', '1.7.0')


def test_ksocle_lu_par_reference_kyslog(tmp_path, monkeypatch):
    attendus = _source(tmp_path / 's')
    f = tmp_path / 'k.kbak'
    monkeypatch.setattr(kbak, 'SCRYPT', dict(kbak.SCRYPT_ANCIEN))     # paramètres d'avant ksocle 0.5.0
    kbak.creer(str(f), appli='kyslog', version='1.7.0', hote='h', phrase='phrase de passe 1234',
               dossier=str(tmp_path / 's'))
    monkeypatch.undo()
    with open(f, 'rb') as x:
        h, _ = ref_kyslog.lire_entete(x)
    ref_kyslog.controler_entete(h, 'kyslog', '1.7.0')
    a = tmp_path / 'a.tar.zst'
    ref_kyslog.dechiffrer(f, 'phrase de passe 1234', a)
    m = ref_kyslog.extraire_archive(a, tmp_path / 'o', 'kyslog')
    assert {x['path'][5:]: x['sha256'] for x in m['files']} == attendus


def test_references_lues_par_ksocle(tmp_path):
    attendus = _source(tmp_path / 's')
    f1 = str(tmp_path / 'kbmc.kbak')
    ref_kbmc.creer(f1, appli='kbmc', version='0.4.2', hote='h', phrase='phrase de passe 1234',
                   dossier=str(tmp_path / 's'))
    _, m = kbak.ouvrir(f1, 'phrase de passe 1234', str(tmp_path / 'o1'))
    assert {e['chemin']: e['sha256'] for e in m['elements']} == attendus
    t = time.time()
    meta = {'app': 'kyslog', 'version': '1.6.2', 'created': ref_kyslog.horodatage(t), 'host': 'h'}
    el = [('data/' + r, tmp_path / 's' / r) for r in attendus]
    man = dict(meta, files=[{'path': n, 'size': p.stat().st_size, 'sha256': ref_kyslog.sha256_fichier(p)}
                            for n, p in el])
    a = tmp_path / 'a.tar.zst'
    ref_kyslog.ecrire_archive(a, man, el, t)
    f2 = tmp_path / 'kyslog.kbak'
    with open(f2, 'wb') as x:
        ref_kyslog.chiffrer(a, x, meta, 'phrase de passe 1234')
    _, m = kbak.ouvrir(str(f2), 'phrase de passe 1234', str(tmp_path / 'o2'))
    assert {e['chemin']: e['sha256'] for e in m['elements']} == attendus


def test_noms_publics_de_la_reference():
    """Tout nom public de la référence kbmc 0.4.2 (kassette, kigrate : `from appbackup import …`, `ab.X`) existe
    dans ksocle.appbackup."""
    import types
    from ksocle import appbackup
    tiers = {'annotations', 'Callable', 'Cipher', 'InvalidTag', 'algorithms', 'modes'}
    publics = [n for n in dir(ref_kbmc) if not n.startswith('_') and n not in tiers
               and not isinstance(getattr(ref_kbmc, n), types.ModuleType)]
    assert [n for n in publics if n not in appbackup.__all__] == []
