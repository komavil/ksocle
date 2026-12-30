# SPDX-License-Identifier: AGPL-3.0-or-later
"""ksocle.kbak 0.4.1 : taille décompressée plafonnée (bombe zstd, revue kstore 1.9.0 N1-2) et paramètres scrypt de
la norme seuls admis avant toute dérivation (N1-1). Chemins module zstandard et commande zstd."""
import os
import time
from collections import namedtuple

import pytest

from ksocle import kbak
from ksocle.admin import kbak as admin_kbak
from ksocle.admin.messages import Refus
from ksocle.erreurs import ErreurSauvegarde

PHRASE = 'phrase de passe de test'
MIO = 1 << 20


@pytest.fixture(params=['module', 'commande'])
def chemin_zstd(request, monkeypatch):
    if request.param == 'module':
        if kbak._zstd is None:
            pytest.skip('module zstandard absent')
        monkeypatch.delenv('KBAK_ZSTD_CLI', raising=False)
    else:
        monkeypatch.setenv('KBAK_ZSTD_CLI', '1')
    return request.param


def _bombe(taille=64 * MIO) -> bytes:
    """Fichier .kbak valide (phrase connue) : 64 Mio de zéros, quelques dizaines de Kio une fois compressés."""
    return kbak.creer_octets([('data/zeros.bin', bytes(taille))], PHRASE, app='essai', version='1.0.0', hote='h')


def test_bombe_compacte():
    assert len(_bombe()) < 64 * 1024


def test_bombe_refusee_au_dela_de_la_limite(chemin_zstd, tmp_path):
    f = tmp_path / 'b.kbak'
    f.write_bytes(_bombe())
    d = tmp_path / 'sortie'
    with pytest.raises(ErreurSauvegarde) as e:
        kbak.ouvrir(str(f), PHRASE, str(d), limite=8 * MIO)
    assert e.value.code == 'trop_gros' and e.value.statut == 413
    assert '8 Mio' in e.value.message('fr') and '8 MiB' in e.value.message('en')
    assert not os.path.exists(d / 'zeros.bin')
    # rien de partiel laissé à côté du dossier de sortie (archive tar décompressée supprimée)
    assert sorted(p.name for p in tmp_path.iterdir()) == ['b.kbak', 'sortie']


def test_bombe_refusee_en_memoire(chemin_zstd):
    with pytest.raises(ErreurSauvegarde) as e:
        kbak.ouvrir_octets(_bombe(), PHRASE, app='essai', version_installee='1.0.0', limite=MIO)
    assert e.value.code == 'trop_gros'


def test_sous_la_limite_accepte(chemin_zstd):
    r = kbak.ouvrir_octets(_bombe(4 * MIO), PHRASE, app='essai', version_installee='1.0.0', limite=8 * MIO)
    assert r['elements']['data/zeros.bin'] == bytes(4 * MIO)


def test_limite_par_variable_d_environnement(chemin_zstd, monkeypatch):
    monkeypatch.setenv('KBAK_MAX_DECOMPRESSE', str(2 * MIO))
    with pytest.raises(ErreurSauvegarde) as e:
        kbak.ouvrir_octets(_bombe(), PHRASE, app='essai', version_installee='1.0.0')
    assert e.value.code == 'trop_gros'
    monkeypatch.setenv('KBAK_MAX_DECOMPRESSE', 'pas-un-nombre')
    assert kbak.limite_decompression('/', None) <= kbak.MAX_DECOMPRESSE


def test_limite_bornee_par_la_place_libre(chemin_zstd, monkeypatch, tmp_path):
    """Sans limite donnée, un /tmp presque plein (tmpfs en RAM des appliances) borne la décompression."""
    vrai = os.statvfs
    Stat = namedtuple('Stat', 'f_bavail f_frsize')
    monkeypatch.setattr(kbak.os, 'statvfs', lambda p: Stat((kbak.MARGE_LIBRE + 16 * MIO) // 4096, 4096))
    assert kbak.limite_decompression(str(tmp_path)) == 8 * MIO
    f = tmp_path / 'b.kbak'
    f.write_bytes(_bombe())
    with pytest.raises(ErreurSauvegarde) as e:
        kbak.apercu(str(f), PHRASE, 'essai', '1.0.0')
    assert e.value.code == 'trop_gros'
    monkeypatch.setattr(kbak.os, 'statvfs', vrai)
    assert kbak.apercu(str(f), PHRASE, 'essai', '1.0.0')['elements'] == [{'chemin': 'zeros.bin', 'taille': 64 * MIO}]


def test_restaurer_plafonne_avant_d_appliquer(chemin_zstd, tmp_path):
    f = tmp_path / 'b.kbak'
    f.write_bytes(_bombe())
    appels = []
    with pytest.raises(ErreurSauvegarde):
        kbak.restaurer(str(f), PHRASE, appli='essai', version_installee='1.0.0',
                       appliquer=lambda d, m: appels.append('appliquer'), avant=lambda: appels.append('avant'),
                       limite=MIO)
    assert appels == []


def test_socle_admin_refus_413(chemin_zstd, tmp_path, monkeypatch):
    f = tmp_path / 'b.kbak'
    f.write_bytes(_bombe())
    a = tmp_path / 'r'
    a.mkdir()
    admin_kbak.dechiffrer(f, PHRASE, a / 'archive.tar.zst')
    monkeypatch.setenv('KBAK_MAX_DECOMPRESSE', str(MIO))
    with pytest.raises(Refus) as e:
        admin_kbak.extraire_archive(a / 'archive.tar.zst', a, 'essai')
    assert e.value.code == 413 and e.value.cle == 'appbackup.trop_gros'
    assert not (a / 'data' / 'zeros.bin').exists()


@pytest.mark.parametrize('kdf', ['"log_n":20,"r":7,"p":4', '"log_n":20,"r":8,"p":1', '"log_n":14,"r":8,"p":1',
                                 '"log_n":17,"r":8,"p":1', '"log_n":18,"r":8,"p":2', '"log_n":15,"r":16,"p":1',
                                 '"log_n":15.0,"r":8,"p":1', '"log_n":18.0,"r":8,"p":1', '"log_n":true,"r":8,"p":1'])
def test_parametres_scrypt_hors_norme_refuses_sans_deriver(tmp_path, kdf, monkeypatch):
    data = kbak.creer_octets([('data/a', b'x')], PHRASE, app='essai', version='1.0.0', hote='h')
    forge = data.replace(b'"log_n":18,"r":8,"p":1', kdf.encode(), 1)
    assert forge != data
    f = tmp_path / 'f.kbak'
    f.write_bytes(forge)
    monkeypatch.setattr(kbak.hashlib, 'scrypt', lambda *a, **k: pytest.fail('dérivation lancée'))
    t = time.monotonic()
    with pytest.raises(ErreurSauvegarde) as e:
        kbak.ouvrir(str(f), PHRASE, str(tmp_path / 'o'))
    assert e.value.code == 'entete' and time.monotonic() - t < 1


def test_nom_trop_long_refus_lisible(tmp_path):
    """Élément au nom trop long pour le système de fichiers : refus « integrite » sans chemin local (N1-3)."""
    data = kbak.creer_octets([('data/' + 'n' * 300, b'x')], PHRASE, app='essai', version='1.0.0', hote='h')
    f = tmp_path / 'f.kbak'
    f.write_bytes(data)
    with pytest.raises(ErreurSauvegarde) as e:
        kbak.ouvrir(str(f), PHRASE, str(tmp_path / 'o'))
    assert e.value.code == 'integrite' and str(tmp_path) not in e.value.message('fr')


def test_codes_non_ascii_refuses_proprement():
    """Chiffres non ASCII (arabe-indien, pleine chasse) : refus, jamais TypeError (N1-4)."""
    from ksocle import acces
    secret = 'JBSWY3DPEHPK3PXP'
    assert acces.totp_verifier(secret, '١٢٣٤٥٦') is False
    assert acces.totp_verifier(secret, '１２３４５６') is False
    assert acces.totp_verifier(secret, acces.totp_code(secret)) is True
    assert acces.code_correct('ÀBCD-1234', 'ABCD-1234') is False
    assert acces.code_correct('abcd-1234', 'ABCD-1234') is True


def test_cout_scrypt_releve_et_ancien_lisible(tmp_path, monkeypatch):
    """ksocle 0.5.0 : écriture en N=2^18 (r=8, p=1) ; un fichier écrit en N=2^15 (avant 0.5.0) reste lisible,
    paramètres lus dans l'en-tête ; seuls ces deux jeux sont admis."""
    assert kbak.SCRYPT == {'log_n': 18, 'r': 8, 'p': 1} and kbak.SCRYPT_ADMIS == {(18, 8, 1), (15, 8, 1)}
    neuf = kbak.creer_octets([('data/a', b'neuf')], PHRASE, app='essai', version='1.0.0', hote='h')
    assert b'"log_n":18,"r":8,"p":1' in neuf
    monkeypatch.setattr(kbak, 'SCRYPT', dict(kbak.SCRYPT_ANCIEN))
    ancien = kbak.creer_octets([('data/a', b'ancien')], PHRASE, app='essai', version='1.0.0', hote='h')
    monkeypatch.undo()
    assert b'"log_n":15,"r":8,"p":1' in ancien
    vus = []
    vrai = kbak.hashlib.scrypt
    monkeypatch.setattr(kbak.hashlib, 'scrypt', lambda *a, **k: vus.append(k['n']) or vrai(*a, **k))
    assert kbak.ouvrir_octets(ancien, PHRASE, app='essai', version_installee='1.0.0')['elements']['data/a'] == b'ancien'
    assert kbak.ouvrir_octets(neuf, PHRASE, app='essai', version_installee='1.0.0')['elements']['data/a'] == b'neuf'
    assert vus == [1 << 15, 1 << 18]
