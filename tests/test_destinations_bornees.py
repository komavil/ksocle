# SPDX-License-Identifier: AGPL-3.0-or-later
"""Fichier reçu d'une destination de sauvegarde : taille annoncée, puis octets comptés, pour chaque protocole."""
import io
import os
import shutil
from types import SimpleNamespace

import pytest

from ksocle import destinations as D
from ksocle.erreurs import ErreurSauvegarde

NOM = 'kstore-2026-12-01-0300.kbak'


def dest(tmp_path, type_='local', moteur='python'):
    r = {'local': {'type': 'local', 'chemin': str(tmp_path / 'src')},
         'smb': {'type': 'smb', 'hote': 'nas.exemple', 'partage': 'p', 'utilisateur': 'u'},
         'sftp': {'type': 'sftp', 'hote': 'nas.exemple', 'chemin': 'p', 'utilisateur': 'u'}}[type_]
    return D.Destination(r, 'x', moteur=moteur)


def refuse(d, local, n=1000):
    with pytest.raises(ErreurSauvegarde) as e:
        d.recuperer(NOM, str(local), n)
    assert e.value.code == 'trop_gros' and not os.path.exists(local)


def test_local(tmp_path):
    (tmp_path / 'src').mkdir()
    (tmp_path / 'src' / NOM).write_bytes(b'x' * 1000)
    d, local = dest(tmp_path), tmp_path / 'recu'
    d.recuperer(NOM, str(local), 1000)
    assert local.read_bytes() == b'x' * 1000
    refuse(d, tmp_path / 'autre', 999)


class Serveur(io.RawIOBase):
    """Annonce peu, envoie sans fin : le client doit s'arrêter seul."""
    def __init__(self):
        self.lus = 0

    def readable(self):
        return True

    def read(self, n=-1):
        self.lus += n
        assert self.lus < 100 * D.BLOC, 'jamais arrêté'
        return b'x' * n

    def prefetch(self, n=None):
        assert n is not None and n <= 1000

    def stat(self):
        return SimpleNamespace(st_size=5 << 40)


@pytest.mark.parametrize('type_', ['smb', 'sftp'])
def test_serveur_menteur_python(tmp_path, monkeypatch, type_):
    d, src = dest(tmp_path, type_), Serveur()
    c = {'smb': D._SmbPy, 'sftp': D._SftpPy}[type_]
    monkeypatch.setattr(c, '__init__', lambda self, d: setattr(self, 'd', d))
    monkeypatch.setattr(c, 'lister', lambda self: [{'nom': NOM, 'taille': 10}])
    monkeypatch.setattr(c, '_p', lambda self, nom: nom)
    client = SimpleNamespace(open_file=lambda *a, **k: src, open=lambda *a, **k: src)
    monkeypatch.setattr(c, '_faire', lambda self, f: f(client, {}) if type_ == 'smb' else f(client))
    refuse(d, tmp_path / 'recu')


def test_taille_annoncee(tmp_path, monkeypatch):
    d = dest(tmp_path, 'smb', 'cli')
    monkeypatch.setattr(D._Smb, 'lister', lambda self: [{'nom': NOM, 'taille': 1001}])
    monkeypatch.setattr(D._Smb, 'recuperer', lambda *a: pytest.fail('copie lancée'))
    refuse(d, tmp_path / 'recu')


@pytest.mark.skipif(not shutil.which('prlimit'), reason='prlimit absent')
@pytest.mark.parametrize('type_', ['smb', 'sftp'])
def test_serveur_menteur_client_en_ligne_de_commande(tmp_path, monkeypatch, type_):
    """smbclient et sftp écrivent eux-mêmes : le noyau les arrête à la limite."""
    d, local, bac = dest(tmp_path, type_, 'cli'), tmp_path / 'recu', tmp_path / 'bin'
    bac.mkdir()
    for nom in ('smbclient', 'sftp', 'sshpass'):
        (bac / nom).write_text(f'#!/bin/sh\nexec dd if=/dev/zero of={local} bs=1000 count=5000\n')
        (bac / nom).chmod(0o755)
    monkeypatch.setenv('PATH', f'{bac}:{os.environ["PATH"]}')
    d.etat = str(tmp_path / 'etat')
    for c in (D._Smb, D._Sftp):
        monkeypatch.setattr(c, 'lister', lambda self: [{'nom': NOM, 'taille': 10}])
    tailles = []
    vrai = D._oublier
    monkeypatch.setattr(D, '_oublier', lambda p: (tailles.append(os.path.getsize(p)), vrai(p)))
    refuse(d, local, 4000)
    assert tailles == [4000]
