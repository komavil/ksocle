# SPDX-License-Identifier: AGPL-3.0-or-later
"""ksocle.destinations : dossier local, validation stricte / libre, délai sans réponse, et — si KSOCLE_NAS_ENV
désigne un fichier NAS_IP / NAS_KBAK_USER / NAS_KBAK_PASSWORD / NAS_SMB_SHARE / NAS_NFS_EXPORT / NAS_SFTP_PATH —
essai réel SMB, NFS et SFTP avec les deux moteurs (écrire, relire, lister, rétention, supprimer)."""
import os
import socket
import threading
import time

import pytest

from ksocle import appbackup as ab
from ksocle import destinations as d


def test_local_aller_retour_et_retention(tmp_path):
    x = ab.Destination({'type': 'local', 'chemin': str(tmp_path / 'dest')})
    assert x.tester()['ok']
    src = tmp_path / 'f.kbak'
    src.write_bytes(b'x' * 10)
    noms = [f'kbmc-h-2026122{i}-020000-v0.4.0.kbak' for i in range(5)]
    for n in noms:
        x.envoyer(src, n)
    assert [e['nom'] for e in x.lister()] == noms
    assert x.appliquer_retention('kbmc', 'h', 2) == noms[:3]
    x.recuperer(noms[-1], tmp_path / 'r')
    assert (tmp_path / 'r').read_bytes() == b'x' * 10
    assert not list((tmp_path / 'dest').glob('*.partiel'))


def test_validation_stricte_et_libre():
    with pytest.raises(ab.ErreurSauvegarde):
        d.valider_destination({'type': 'smb', 'hote': 'nas', 'partage': 'Sauvegardes été'})
    r = d.valider_destination({'type': 'smb', 'hote': 'nas', 'partage': 'Sauvegardes été'}, strict=False)
    assert r['partage'] == 'Sauvegardes été'
    s = d.valider_destination({'type': 'sftp', 'hote': 'nas', 'utilisateur': 'u', 'chemin': '/srv/kbak/'})
    assert s['chemin'] == '/srv/kbak'
    n = d.valider_destination({'type': 'nfs', 'hote': 'nas', 'export': '/e', 'uid': '1000', 'gid': 0})
    assert (n['uid'], n['gid']) == (1000, 0)
    with pytest.raises(ab.ErreurSauvegarde):
        d.valider_destination({'type': 'local', 'chemin': 'relatif'}, types=d.TYPES)


def test_message_fr_en():
    e = ab.ErreurSauvegarde('delai', delai=12)
    assert e.message('fr').endswith('pas de réponse en 12 s.') and 'no answer within 12 s' in e.message('en')
    assert e.cle == 'appbackup.delai' and e.statut == 504 and e.detail('en')['key'] == 'appbackup.delai'


@pytest.fixture
def muet():
    """Serveur TCP qui accepte et ne répond jamais (destination « sans réponse »)."""
    s = socket.socket()
    s.bind(('127.0.0.1', 0))
    s.listen(8)
    conns = []
    arret = threading.Event()

    def boucle():
        s.settimeout(0.2)
        while not arret.is_set():
            try:
                conns.append(s.accept()[0])
            except OSError:
                pass
    t = threading.Thread(target=boucle, daemon=True)
    t.start()
    yield s.getsockname()[1]
    arret.set()
    for c in conns:
        c.close()
    s.close()


def test_sftp_sans_reponse_erreur_lisible(muet, tmp_path):
    """Correctif kastel 0.4.0 généralisé : pas de réponse = ErreurSauvegarde lisible, en temps borné."""
    if not (d.shutil.which('sftp') and d.shutil.which('sshpass')):
        pytest.skip('sftp / sshpass absents')
    x = ab.Destination({'type': 'sftp', 'hote': '127.0.0.1', 'port': muet, 'utilisateur': 'u'}, 'mdp',
                       dossier_etat=str(tmp_path), delai=3)
    t0 = time.time()
    with pytest.raises(ab.ErreurSauvegarde) as e:
        x.lister()
    assert time.time() - t0 < 60
    assert e.value.code in ('delai', 'destination')
    assert e.value.message('fr').startswith('Destination injoignable ou refusée')


def test_avec_delai():
    with pytest.raises(ab.ErreurSauvegarde) as e:
        d._avec_delai(lambda: time.sleep(5), 1)
    assert e.value.code == 'delai'
    assert d._avec_delai(lambda: 42, 1) == 42
    with pytest.raises(ZeroDivisionError):
        d._avec_delai(lambda: 1 / 0, 1)


# --------------------------------------------------------------------------------------- essai réel (facultatif)
def _nas():
    f = os.environ.get('KSOCLE_NAS_ENV')
    if not f or not os.path.isfile(f):
        return None
    v = {}
    for ln in open(f, encoding='utf-8'):
        if '=' in ln and not ln.lstrip().startswith('#'):
            k, _, x = ln.strip().partition('=')
            v[k] = x
    return v


NAS = _nas()


@pytest.mark.skipif(NAS is None, reason='KSOCLE_NAS_ENV absent : essai réel sauté')
@pytest.mark.parametrize('moteur', ['cli', 'python'])
@pytest.mark.parametrize('type_', ['smb', 'nfs', 'sftp'])
def test_nas_reel(type_, moteur, tmp_path):
    r = {'type': type_, 'hote': NAS['NAS_IP'], 'utilisateur': NAS['NAS_KBAK_USER'], 'partage': NAS['NAS_SMB_SHARE'],
         'export': NAS['NAS_NFS_EXPORT'], 'chemin': f'ksocle-essai/{moteur}'}
    if type_ == 'sftp':
        r['chemin'] = NAS['NAS_SFTP_PATH'] + f'/ksocle-essai-{moteur}'
        if moteur == 'python':
            with pytest.raises(ab.ErreurSauvegarde) as e:
                ab.Destination(r, NAS['NAS_KBAK_PASSWORD'], moteur='python').lister()
            assert e.value.code == 'empreinte_inconnue'
            r['empreinte'] = e.value.params['empreinte']
    if type_ == 'nfs':
        r['chemin'] = f'ksocle-essai-{moteur}'
    x = ab.Destination(r, NAS['NAS_KBAK_PASSWORD'], dossier_etat=str(tmp_path), moteur=moteur, delai=30)
    assert x.tester()['ok']
    src = tmp_path / 'f.kbak'
    src.write_bytes(os.urandom(3 << 20))
    noms = [f'ksocle-essai-2026122{i}-020000-v0.1.0.kbak' for i in range(3)]
    for n in noms:
        x.envoyer(src, n)
    assert [e['nom'] for e in x.lister() if e['nom'].startswith('ksocle-essai-')] == noms
    assert x.appliquer_retention('ksocle', 'essai', 1) == noms[:2]
    x.recuperer(noms[2], tmp_path / 'r')
    assert (tmp_path / 'r').read_bytes() == src.read_bytes()
    x.supprimer(noms[2])
    assert not [e for e in x.lister() if e['nom'].startswith('ksocle-essai-')]
    if type_ != 'nfs':                      # NFS v3 : pas de mot de passe (AUTH_SYS, uid/gid)
        with pytest.raises(ab.ErreurSauvegarde) as e:
            ab.Destination(r, 'mauvais mot de passe', dossier_etat=str(tmp_path), moteur=moteur, delai=30).lister()
        assert e.value.code in ('auth', 'destination')
