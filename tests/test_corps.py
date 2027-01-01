# SPDX-License-Identifier: AGPL-3.0-or-later
"""Corps des requêtes borné avant la connexion (ksocle.corps) : octets comptés, routes d'envoi à part."""
import pytest
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient

from ksocle.admin import Appli, Socle
from ksocle.corps import CORPS_MAX, motif

H = {'X-Requested-With': 'essai'}


@pytest.fixture
def c(tmp_path):
    s, app = Socle(Appli('essai', '1.0.0', tmp_path, tmp_path / 'e.db', sans_cle=True)), FastAPI()
    s.installer(app)
    s.envois.update({'/api/v1/images/{nom}': None, '/api/v1/vignette': 2 * CORPS_MAX})
    app.state.lus = 0

    async def lire(request: Request):
        n = 0
        async for m in request.stream():
            n += len(m)
            app.state.lus = n
        return {'n': n}
    for chemin in ('/api/v1/images/{nom}', '/api/v1/images/{nom}/suite', '/api/v1/vignette', '/api/v1/autre'):
        app.add_api_route(chemin, lire, methods=['POST'])
    s.publiques.add('/api/v1/autre')
    return TestClient(app, headers=H)


def flux(total, pas=65536):
    for _ in range(total // pas):
        yield b'x' * pas


@pytest.mark.parametrize('annonce', [True, False])
@pytest.mark.parametrize('chemin', ['/api/v1/auth/login', '/api/v1/auth/totp', '/api/v1/setup/start', '/api/v1/autre'])
def test_trop_grand_refuse(c, chemin, annonce):
    n = 5 * CORPS_MAX
    r = c.post(chemin, content=b'x' * n if annonce else flux(n), headers={'Accept-Language': 'fr'})
    assert r.status_code == 413 and r.json()['key'] == 'corps.trop_grand' and '1 Mio' in r.json()['detail']
    assert c.app.state.lus <= CORPS_MAX                     # rien n'est gardé au-delà
    assert 'too large' in c.post(chemin, content=flux(n), headers={'X-Langue': 'en'}).json()['detail']


def test_longueur_mensongere(c):
    assert c.post('/api/v1/auth/login', content=flux(2 * CORPS_MAX), headers={'Content-Length': '10'}).status_code == 413


def test_corps_normal_et_envois(c):
    assert c.post('/api/v1/auth/login', json={'username': 'x' * 1000, 'password': 'y'}).status_code == 401
    assert c.post('/api/v1/autre', content=b'x' * CORPS_MAX).json() == {'n': CORPS_MAX}
    assert c.post('/api/v1/images/a.iso', content=flux(6 * CORPS_MAX)).json() == {'n': 6 * CORPS_MAX}
    assert c.post('/api/v1/images/a/suite', content=flux(2 * CORPS_MAX)).status_code == 413
    assert c.post('/api/v1/vignette', content=flux(2 * CORPS_MAX)).status_code == 200
    assert c.post('/api/v1/vignette', content=flux(3 * CORPS_MAX)).status_code == 413


def test_envois_du_socle(tmp_path):
    from ksocle.admin.sauvegarde import MAX_RECU
    from ksocle.appliance import page
    s, app = Socle(Appli('essai', '1.0.0', tmp_path, tmp_path / 'e.db', sans_cle=True)), FastAPI()
    s.installer(app)
    page.installer(app, s, 'essai')
    assert MAX_RECU > CORPS_MAX
    assert set(s.envois) == {'/api/v1/security/import', '/api/v1/appbackup/restore/upload', '/api/v1/setup/restore/upload',
                             '/api/v1/immuable/maj/envoi/{fichier}'}
    c = TestClient(app, headers=H)
    assert c.post('/api/v1/appbackup/restore/upload', content=flux(2 * CORPS_MAX)).json()['key'] == 'appbackup.pas_kbak'
    assert c.post('/api/v1/immuable/maj', content=flux(2 * CORPS_MAX)).status_code == 413


def test_motif():
    assert motif('/a/{x}/b').fullmatch('/a/1/b/') and not motif('/a/{x}/b').fullmatch('/a/1/2/b') and not motif('/a.b').fullmatch('/axb')
