# SPDX-License-Identifier: AGPL-3.0-or-later
"""Sessions fermées pour de bon, anciens chemins 1.x aussi stricts que /api/v1, enrôlement TOTP non remplaçable, console root qui
n'ouvre pas les fichiers du service (revue de l'administration commune, 2026-12-29)."""
import contextlib
import os
import signal
import subprocess
import sys
import tempfile
import textwrap
import time
from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from ksocle.admin import Appli, Socle
from ksocle.admin.acces import totp_a

H = {'X-Requested-With': 'essai'}
MDP = 'un-mot-de-passe-long'


def pret(tmp_path, **k):
    s = Socle(Appli('essai', '1.0.0', tmp_path, tmp_path / 'e.db', **k))
    app = FastAPI()
    s.installer(app)
    s.acces.creer_local('chef', MDP, 'admin', False)
    return s, app


def entrer(app, u='chef', mdp=MDP):
    c = TestClient(app, base_url='https://essai.exemple')
    assert c.post('/api/v1/auth/login', json={'username': u, 'password': mdp}, headers=H).status_code == 200
    return c


def rejouer(app, cookie):
    return TestClient(app, base_url='https://essai.exemple', cookies={'essai_session': cookie}).get('/api/v1/me').status_code


def test_deconnexion_ferme_cette_session_seulement(tmp_path):
    s, app = pret(tmp_path)
    a, b = entrer(app), entrer(app)
    vole = a.cookies['essai_session']
    assert rejouer(app, vole) == 200
    assert a.post('/api/v1/auth/logout', json={}, headers=H).status_code == 200
    assert rejouer(app, vole) == 401 and b.get('/api/v1/me').status_code == 200
    s2 = Socle(Appli('essai', '1.0.0', tmp_path, tmp_path / 'e.db'))          # gardé après un redémarrage
    app2 = FastAPI()
    s2.installer(app2)
    assert rejouer(app2, vole) == 401 and rejouer(app2, b.cookies['essai_session']) == 200


def test_mot_de_passe_change_ferme_les_autres_sessions(tmp_path):
    s, app = pret(tmp_path)
    a, b = entrer(app), entrer(app)
    r = a.post('/api/v1/me/password', json={'current': MDP, 'password': MDP + '2', 'confirmation': MDP + '2'}, headers=H)
    assert r.status_code == 200 and a.get('/api/v1/me').status_code == 200 and b.get('/api/v1/me').status_code == 401
    # changé par une autre voie (import, restauration, copie scellée remise)
    from ksocle.admin.acces import hacher
    s.stock.ecrire('UPDATE socle_comptes SET hash=? WHERE utilisateur=?', (hacher('encore-un-autre-long'), 'chef'))
    assert a.get('/api/v1/me').status_code == 401


def test_alias_1x_refuse_jeton_et_exige_une_preuve(tmp_path):
    s, app = pret(tmp_path, confirmer_acces=True)
    c = entrer(app)
    v = c.post('/api/v1/access/tokens', json={'name': 'j', 'role': 'admin', 'reauth_password': MDP}, headers=H).json()['valeur']
    j = TestClient(app, base_url='https://essai.exemple', headers={'Authorization': 'Bearer ' + v})
    assert j.post('/api/acces/installation/debut', json={}).status_code == 403
    assert c.post('/api/acces/installation/debut', json={}, headers=H).status_code == 401
    assert c.request('DELETE', '/api/acces/locaux/chef', json={}, headers=H).status_code == 401
    d = c.post('/api/acces/installation/debut', json={'reauth_password': MDP}, headers=H).json()
    r = c.post('/api/acces/installation/fin', headers=H, json={'jeton': d['jeton'], 'utilisateur': 'second', 'mot_de_passe': MDP,
                                                             'totp': totp_a(d['totp_secret'], int(time.time()))})
    assert r.status_code == 200
    e = [x for x in s.audit.lister()['entrees'] if x['action'] == 'account.create']
    assert e and e[0]['objet'] == 'second' and e[0]['acteur'] == 'chef'


def test_alias_1x_absents_d_une_appli_reprise(tmp_path):
    _, app = pret(tmp_path, reprise=lambda: None)
    c = entrer(app)
    assert c.get('/api/moi').status_code == 404
    assert c.post('/api/acces/installation/debut', json={}, headers=H).status_code == 404


def test_un_seul_enrolement_totp_gagne(tmp_path):
    s, app = pret(tmp_path)
    s.acces.creer_local('nouveau', MDP, 'admin', True)
    c = TestClient(app, base_url='https://essai.exemple', headers=H)
    avant, bon = (c.post('/api/v1/auth/login', json={'username': 'nouveau', 'password': MDP}).json() for _ in range(2))
    for t, attendu in ((bon, 200), (avant, 401)):
        r = c.post('/api/v1/auth/totp', json={'ticket': t['ticket'], 'code': totp_a(t['totp_secret'], int(time.time()))})
        assert r.status_code == attendu, r.text
    assert s.stock.lire("SELECT totp_secret FROM socle_comptes WHERE utilisateur='nouveau'")[0][0] == bon['totp_secret']


@pytest.mark.parametrize('valeur', ['5', '[1]', '"x"', '{"a":"b"}', 'pas du json'])
def test_reglages_de_session_abimes(tmp_path, valeur):
    s, app = pret(tmp_path)
    c = entrer(app)
    s.stock.poser('sessions_fermees', {})
    s.stock.ecrire("UPDATE socle_reglages SET valeur=? WHERE cle='sessions_fermees'", (valeur,))
    assert c.get('/api/v1/me').status_code == 200 and c.get('/api/v1/auth/methods').status_code == 200
    assert c.post('/api/v1/auth/logout', json={}, headers=H).status_code == 200
    s.stock.poser('session_gen', 'abc')
    assert entrer(app).get('/api/v1/me').status_code == 200


def test_trop_de_sessions_fermees_ferme_tout(tmp_path):
    s, app = pret(tmp_path)
    a, b = entrer(app), entrer(app)
    vole = a.cookies['essai_session']
    a.post('/api/v1/auth/logout', json={}, headers=H)
    loin = time.time() + 1e6
    s.stock.poser('sessions_fermees', {**s.stock.reglage('sessions_fermees'), **{f'x{i}': loin for i in range(5000)}})
    b.post('/api/v1/auth/logout', json={}, headers=H)
    assert rejouer(app, vole) == 401 and entrer(app).get('/api/v1/me').status_code == 200


def test_alias_1x_reprise_posee_apres_coup(tmp_path):
    a = Appli('essai', '1.0.0', tmp_path, tmp_path / 'e.db')
    a.reprise = lambda: None
    assert not a.sert_alias_1x()
    a.alias_1x = True
    assert a.sert_alias_1x()


@pytest.mark.parametrize('d', [{'jetons': [{'nom': 'j', 'role': 'admin', 'empreinte': 'a' * 64, 'cree': 'x'}]},
                               {'audit': [{'ts': 'x', 'action': 'a'}]}, {'comptes': 5}])
def test_ancien_stockage_abime(tmp_path, d, capsys):
    """Toute donnée abîmée donne la même erreur ; `reset-admin` rend la main au propriétaire de la machine."""
    from ksocle.admin.ctl import main
    from ksocle.admin.reprise import RepriseErreur
    a = Appli('essai', '1.0.0', tmp_path, tmp_path / 'e.db', reprise=lambda: d)
    with pytest.raises(RepriseErreur):
        Socle(a)
    assert main(a, ['enroll-code']) == 1
    assert main(a, ['reset-admin']) == 0 and capsys.readouterr().out.strip()
    assert Socle(a).acces.besoin_enrolement()


def test_copie_vide_jamais_convertie():
    from ksocle.admin.scelles import convertir_copie
    assert convertir_copie(b'{}', lambda x: pytest.fail('convertie')) == b'{}'


FAUX_ROOT = textwrap.dedent('''
    import os, sys
    from pathlib import Path
    from ksocle.admin.ctl import sous_le_compte
    d = Path(sys.argv[1]); s = d / 'donnees'; s.mkdir(); os.chown(s, 1, 1)
    r = d / 'root.txt'; r.write_text('secret-de-root'); r.chmod(0o600)
    (s / 'lien').symlink_to(r)
    lire = lambda: (d / 'vu').write_text((s / 'lien').read_text())
    assert not sous_le_compte(s, lire) and not (d / 'vu').exists()
    def note(): (s / 'ok').write_text(str(os.getresuid()))
    assert sous_le_compte(s, note) and (s / 'ok').read_text() == '(1, 1, 1)' and os.geteuid() == 0
    print('bon')
''')


def borne(*cmd, delai=120, input=None, **k):
    """Commande bornée, tout son groupe arrêté ensuite : refusé (Docker), « unshare --map-auto » laisse un enfant qui garde la sortie
    ouverte, et subprocess.run n'en revient jamais."""
    with subprocess.Popen([str(x) for x in cmd], stdin=subprocess.DEVNULL if input is None else subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, start_new_session=True, **k) as p:
        try:
            sortie, erreurs = p.communicate(input, timeout=delai)
        finally:
            with contextlib.suppress(ProcessLookupError):
                os.killpg(p.pid, signal.SIGKILL)
    return subprocess.CompletedProcess(cmd, p.returncode, sortie, erreurs)


def espaces() -> bool:
    """Espaces de noms permis ici : d'abord sans --map-auto, qui répond tout de suite."""
    return (borne('unshare', '--map-root-user', '-m', 'true', delai=20).returncode == 0
            and borne('unshare', '--map-root-user', '--map-auto', '-m', 'true', delai=20).returncode == 0)


def test_console_root_ne_suit_pas_les_liens_du_service():
    prefixe = ['unshare', '--user', '--map-root-user', '--map-auto']
    if not espaces():
        pytest.skip('espaces de noms utilisateur ou newuidmap absents')
    d = tempfile.mkdtemp(prefix='ksocle-root-')             # les parents de tmp_path sont fermés aux autres comptes
    os.chmod(d, 0o755)
    r = borne(*prefixe, sys.executable, '-c', FAUX_ROOT, d, text=True, cwd=Path(__file__).resolve().parents[1])
    assert borne(*prefixe, 'rm', '-rf', d).returncode == 0
    assert r.stdout.strip().endswith('bon'), r.stderr[-1500:]
