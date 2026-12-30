# SPDX-License-Identifier: AGPL-3.0-or-later
"""ksocle.conteneur (mode d'installation, client du service ksocle-maj) et page Mises à jour en Docker
(ksocle.admin.maj : annonce de l'image, bouton, POST /api/v1/updates/apply). Aucun Docker réel."""
from __future__ import annotations

import asyncio
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

import ksocle
from ksocle import conteneur

D = 'sha256:' + 'd' * 64
DEPOT = 'ghcr.io/proprio/essai'


# ------------------------------------------------------------------ mode
def test_mode(tmp_path):
    assert conteneur.mode({}, str(tmp_path)) == 'classique'
    (tmp_path / 'proc').mkdir()
    (tmp_path / 'proc' / 'cmdline').write_text('BOOT_IMAGE=/vmlinuz boot=socle quiet\n')
    assert conteneur.mode({}, str(tmp_path)) == 'appliance'
    (tmp_path / '.dockerenv').write_text('')
    assert conteneur.mode({}, str(tmp_path)) == 'docker'          # conteneur sur une appliance : Docker gagne
    assert conteneur.mode({'KUBERNETES_SERVICE_HOST': '10.0.0.1'}, str(tmp_path)) == 'kubernetes'
    assert conteneur.mode({'KSOCLE_MODE': 'classique'}, str(tmp_path)) == 'classique'
    p = tmp_path / 'podman'
    (p / 'run').mkdir(parents=True)
    (p / 'run' / '.containerenv').write_text('')
    assert conteneur.mode({}, str(p)) == 'docker'


def test_mode_force_inconnu_ignore(tmp_path):
    assert conteneur.mode({'KSOCLE_MODE': 'root'}, str(tmp_path)) == 'classique'


def test_commande():
    assert conteneur.commande('docker') == 'docker compose pull && docker compose up -d'
    assert conteneur.commande('kubernetes', 'essai').startswith('helm upgrade essai ')
    assert conteneur.commande('appliance') is None and conteneur.commande('classique') is None


def test_profils():
    assert 'conteneur' in ksocle.modules('client') and 'conteneur' in ksocle.modules('local')


# ------------------------------------------------------------------ annonce de l'image
def test_annonce():
    a = json.dumps({'image': DEPOT, 'version': '2.0.0', 'digest': D}).encode()
    assert conteneur.lire_annonce(a, DEPOT, '2.0.0') == {'image': DEPOT, 'version': '2.0.0', 'digest': D}
    for mauvais in (json.dumps({'image': 'ghcr.io/autre/essai', 'version': '2.0.0', 'digest': D}),
                    json.dumps({'image': DEPOT, 'version': '1.9.0', 'digest': D}),
                    json.dumps({'image': DEPOT, 'version': '2.0.0', 'digest': 'sha256:zz'}),
                    '[1]', '{'):
        with pytest.raises(conteneur.ErreurService):
            conteneur.lire_annonce(mauvais.encode(), DEPOT, '2.0.0')
    assert conteneur.nom_annonce('essai', '2.0.0') == 'essai-2.0.0-image.json'


# ------------------------------------------------------------------ client du service
@pytest.mark.parametrize('url', ['https://ksocle-maj:8090', 'http://ksocle-maj:8090/v1', 'file:///etc', 'http://a b',
                                 'http://user@host'])
def test_adresse_service_refusee(url):
    with pytest.raises(ValueError):
        conteneur.ServiceMaj(url)


def test_depuis_env():
    s = conteneur.ServiceMaj.depuis_env('mon-appli', {'MON_APPLI_MAJ_SERVICE': 'http://maj:9000',
                                                      'MON_APPLI_MAJ_JETON': '/x/jeton'})
    assert s.url == 'http://maj:9000' and s.fichier_jeton == '/x/jeton'
    s = conteneur.ServiceMaj.depuis_env('essai', {})
    assert s.url == conteneur.SERVICE_DEFAUT and s.fichier_jeton == conteneur.JETON_DEFAUT


class _FauxService:
    def __init__(self, jeton):
        self.jeton = jeton
        self.recus = []
        exterieur = self

        class G(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _r(self, code, corps):
                d = json.dumps(corps).encode()
                self.send_response(code)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(d)))
                self.end_headers()
                self.wfile.write(d)

            def do_GET(self):
                if self.path == '/v1/sante':
                    return self._r(200, {'ok': True})
                if self.headers.get('Authorization') != f'Bearer {exterieur.jeton}':
                    return self._r(401, {'erreur': 'jeton absent ou faux'})
                self._r(200, {'maj': {'etat': 'inactif'}, 'conteneurs': [{'version': '1.0.0'}]})

            def do_POST(self):
                if self.headers.get('Authorization') != f'Bearer {exterieur.jeton}':
                    return self._r(401, {'erreur': 'jeton absent ou faux'})
                c = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
                exterieur.recus.append(c)
                if c['version'] == '9.9.9':
                    return self._r(409, {'erreur': 'pas plus récente'})
                self._r(202, {'etat': 'en_cours', 'version': c['version']})

        self.srv = ThreadingHTTPServer(('127.0.0.1', 0), G)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.url = f'http://127.0.0.1:{self.srv.server_address[1]}'

    def arreter(self):
        self.srv.shutdown()
        self.srv.server_close()


@pytest.fixture
def service(tmp_path):
    jeton = 'J' * 43
    f = tmp_path / 'jeton'
    f.write_text(jeton)
    s = _FauxService(jeton)
    yield conteneur.ServiceMaj(s.url.replace('127.0.0.1', 'localhost'), str(f)), s, f
    s.arreter()


def test_client_service(service):
    cli, faux, f = service
    assert cli.disponible() and cli.etat()['maj']['etat'] == 'inactif'
    assert cli.demander('2.0.0', D)['etat'] == 'en_cours'
    assert faux.recus == [{'version': '2.0.0', 'empreinte': D}]
    with pytest.raises(conteneur.ErreurService) as e:
        cli.demander('9.9.9', D)
    assert e.value.code == 409 and 'plus récente' in str(e.value)
    with pytest.raises(conteneur.ErreurService):
        cli.demander('2.0.0; rm -rf /', D)                         # refus côté client aussi
    f.write_text('trop-court')
    assert cli.jeton() is None and not cli.disponible()
    f.unlink()
    with pytest.raises(conteneur.ErreurService, match='non activé'):
        cli.etat()


def test_jeton_change(service):
    cli, faux, f = service
    faux.jeton = 'K' * 43                                           # service redémarré : nouveau jeton
    with pytest.raises(conteneur.ErreurService):
        cli.etat()
    f.write_text('K' * 43)                                          # relu à chaque appel
    assert cli.etat()['conteneurs'][0]['version'] == '1.0.0'


# ------------------------------------------------------------------ ksocle.admin.maj
def _maj(monkeypatch, mode='docker', service=None):
    pytest.importorskip('fastapi')
    from ksocle.admin.maj import Maj
    monkeypatch.setattr(conteneur, 'mode', lambda *a, **k: mode)
    m = Maj('1.0.0', 'proprio/essai', 'essai')
    if service is not None:
        m.service = service
    return m


def test_resume_selon_le_mode(monkeypatch):
    m = _maj(monkeypatch, 'kubernetes')
    r = m.resume()
    assert r['mode'] == 'kubernetes' and r['commande_maj'].startswith('helm upgrade essai') and r['bouton'] is False
    m = _maj(monkeypatch, 'appliance')
    assert m.resume()['commande_maj'] is None and m.service is None
    m = _maj(monkeypatch, 'docker')
    assert m.resume()['commande_maj'] == conteneur.COMMANDE_DOCKER and m.image == DEPOT


def test_annonce_lue_dans_la_release(monkeypatch):
    import httpx
    m = _maj(monkeypatch)
    corps = json.dumps({'image': DEPOT, 'version': '2.0.0', 'digest': D}).encode()

    def repondre(req):
        assert req.url.host == 'objects.example.org'
        return httpx.Response(200, content=corps)

    async def essai():
        async with httpx.AsyncClient(transport=httpx.MockTransport(repondre)) as c:
            ok = await m._annonce(c, {'essai-2.0.0-image.json': 'https://objects.example.org/a'}, '2.0.0',
                                ('objects.example.org',))
            http_ = await m._annonce(c, {'essai-2.0.0-image.json': 'http://objects.example.org/a'}, '2.0.0')
            absente = await m._annonce(c, {}, '2.0.0')
            autre = await m._annonce(c, {'essai-2.0.0-image.json': 'https://objects.example.org/a'}, '2.0.1',
                                   ('objects.example.org',))
        return ok, http_, absente, autre
    ok, http_, absente, autre = asyncio.run(essai())
    assert ok['digest'] == D and http_ is None and absente is None and autre is None


class _ServiceSimule:
    def __init__(self, actif=True, code=None):
        self.actif, self.code, self.demandes = actif, code, []

    def jeton(self):
        return 'x' * 40 if self.actif else None

    def etat(self):
        if not self.actif:
            raise conteneur.ErreurService('service de mise à jour non activé (jeton absent)')
        return {'maj': {'etat': 'inactif'}, 'conteneurs': []}

    def demander(self, version, empreinte):
        if self.code:
            raise conteneur.ErreurService('refus du service', self.code)
        self.demandes.append((version, empreinte))
        return {'etat': 'en_cours', 'version': version}


def test_appliquer(monkeypatch):
    from ksocle.admin.messages import Refus
    svc = _ServiceSimule()
    m = _maj(monkeypatch, service=svc)
    with pytest.raises(Refus) as e:
        asyncio.run(m.appliquer('2.0.0'))
    assert e.value.cle == 'maj.pas_de_maj'                          # rien de vérifié encore
    m.etat.update(derniere='2.0.0', maj_disponible=True)
    with pytest.raises(Refus) as e:
        asyncio.run(m.appliquer('2.0.0'))
    assert e.value.cle == 'maj.annonce_absente'
    m.etat['annonce'] = {'image': DEPOT, 'version': '2.0.0', 'digest': D}
    with pytest.raises(Refus) as e:
        asyncio.run(m.appliquer('1.5.0'))                           # autre version que celle vérifiée
    assert e.value.cle == 'maj.pas_de_maj'
    assert asyncio.run(m.lire_service())['actif'] is True and m.bouton_possible()
    assert asyncio.run(m.appliquer('2.0.0'))['etat'] == 'en_cours'
    assert svc.demandes == [('2.0.0', D)]                           # l'empreinte vient de la release, pas du client
    svc.code = 500
    with pytest.raises(Refus) as e:
        asyncio.run(m.appliquer('2.0.0'))
    assert e.value.code == 502 and e.value.cle == 'maj.service_erreur'
    svc.actif = False
    with pytest.raises(Refus) as e:
        asyncio.run(m.appliquer('2.0.0'))
    assert e.value.cle == 'maj.service_absent' and not m.bouton_possible()


def test_appliquer_hors_docker(monkeypatch):
    from ksocle.admin.messages import Refus
    m = _maj(monkeypatch, 'appliance')
    with pytest.raises(Refus) as e:
        asyncio.run(m.appliquer('2.0.0'))
    assert e.value.cle == 'maj.mode' and e.value.code == 409


def test_route_apply(monkeypatch, tmp_path):
    pytest.importorskip('fastapi')
    pytest.importorskip('jwt')
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from ksocle.admin import Appli, Socle
    monkeypatch.setattr(conteneur, 'mode', lambda *a, **k: 'docker')
    d = tmp_path / 'd'
    d.mkdir()
    socle = Socle(Appli(nom='essai', version='1.0.0', donnees=d, base=d / 'essai.sqlite', cle_passerelle='cle-test', reauth_passerelle=True))
    svc = _ServiceSimule()
    socle.maj.service = svc
    socle.maj.etat.update(derniere='2.0.0', maj_disponible=True,
                          annonce={'image': socle.maj.image, 'version': '2.0.0', 'digest': D})
    app = FastAPI()
    socle.installer(app)
    h = {'X-Essai-Cle': 'cle-test', 'X-Requested-With': 'essai'}
    try:
        with TestClient(app) as c:
            assert c.post('/api/v1/updates/apply', json={'version': '2.0.0'}).status_code in (401, 403)
            r = c.post('/api/v1/updates/apply', json={'version': '3.0.0'}, headers=h)
            assert r.status_code == 409 and r.json()['key'] == 'maj.pas_de_maj'
            r = c.post('/api/v1/updates/apply', json={'version': 2}, headers=h)
            assert r.status_code == 422
            r = c.get('/api/v1/updates', headers=h).json()
            assert r['mode'] == 'docker' and 'bouton' in r and 'service' in r
            r = c.post('/api/v1/updates/apply', json={'version': '2.0.0'}, headers=h)
            assert r.status_code == 200 and r.json()['etat'] == 'en_cours'
            assert c.get('/api/v1/updates/service', headers=h).json()['actif'] is True
            journal = socle.audit.lister('', 50, None, '')
            actions = [x['action'] for x in journal['entrees']]
            assert actions.count('update.apply') == 2
    finally:
        socle.stock.fermer()


def test_textes_fr_en():
    i18n = (Path(ksocle.chemin_web()) / 'socle' / 'i18n.js').read_text(encoding='utf-8')
    for cle in ('maj.appliquer', 'maj.appliquer_texte', 'maj.svc_titre', 'maj.svc_inactif', 'maj.mode_docker',
                'maj.mode_appliance', 'maj.mode_kubernetes', 'maj.mode_classique', 'maj.svc_retour_arriere',
                'maj.svc_retour_arriere_echoue', 'maj.appliance', 'maj.appliquer_echec'):
        assert i18n.count(f'"{cle}"') == 2, cle
