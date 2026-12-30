# SPDX-License-Identifier: AGPL-3.0-or-later
"""KF-SYS-03 (revue konfora 0.1.0) : lectures bornées des clients HTTP du socle, un test par endroit.

Chaque client (OIDC, mises à jour : release GitHub / GitLab / JSON, annonce de l'image ; alertes : autorité OAuth ;
CVE : OSV et base Debian) doit : ne demander aucune compression, refuser une réponse compressée sans la décoder,
compter les octets reçus en flux et couper au-delà de son maximum. Les réponses simulées sont de vrais flux
(`httpx.SyncByteStream` / `AsyncByteStream`, jamais préchargés) : le comptage des octets bruts est bien exercé.
"""
from __future__ import annotations

import asyncio
import gzip
import io
import json

import httpx
import pytest

from ksocle import cve
from ksocle.admin import lecture
from ksocle.admin.messages import Refus

# bombe : 64 Mio de zéros -> environ 64 Kio en gzip ; jamais décompressée
BOMBE = gzip.compress(b'\0' * (64 << 20), 9)


class Flux(httpx.SyncByteStream):
    def __init__(self, morceaux):
        self.morceaux = list(morceaux)
        self.lus = 0

    def __iter__(self):
        for m in self.morceaux:
            self.lus += len(m)
            yield m


class FluxAsync(httpx.AsyncByteStream):
    def __init__(self, morceaux):
        self.morceaux = list(morceaux)

    async def __aiter__(self):
        for m in self.morceaux:
            yield m


def _gros(n_mio: int, morceau: int = 1 << 16):
    """Flux sans Content-Length de n_mio Mio (le contrôle se fait en comptant, pas sur l'en-tête)."""
    return [b' ' * morceau] * ((n_mio << 20) // morceau)


# ---------------------------------------------------------------------- module commun
def test_lecture_commune_refuse_compression_taille_et_delai():
    r = httpx.Response(200, headers={'Content-Encoding': 'gzip'}, stream=Flux([BOMBE]))
    with pytest.raises(lecture.ReponseRefusee, match='compressée'):
        lecture.lire(r, 1 << 20)
    r = httpx.Response(200, headers={'Content-Length': str(2 << 20)}, stream=Flux([b'x']))
    with pytest.raises(lecture.ReponseRefusee, match='trop grande'):
        lecture.lire(r, 1 << 20)
    f = Flux(_gros(8))
    with pytest.raises(lecture.ReponseRefusee, match='trop grande'):
        lecture.lire(httpx.Response(200, stream=f), 1 << 20)
    assert f.lus <= (1 << 20) + (1 << 16)                 # coupé dès le maximum dépassé
    with pytest.raises(lecture.ReponseRefusee, match='délai'):
        lecture.lire(httpx.Response(200, stream=Flux([b'a', b'b'])), 100, echeance=0)
    assert lecture.lire(httpx.Response(200, headers={'Content-Encoding': 'identity'}, stream=Flux([b'{}'])), 10) == b'{}'
    with pytest.raises(ValueError):
        lecture.json_de(b'[' * 100000)
    with pytest.raises(lecture.ReponseRefusee, match='compressée'):
        asyncio.run(lecture.alire(httpx.Response(200, headers={'Content-Encoding': 'zstd'}, stream=FluxAsync([b'x'])), 10))


# ---------------------------------------------------------------------- OIDC (ksocle.admin.acces)
def _acces(tmp_path, handler):
    from ksocle.admin import Appli, Socle
    d = tmp_path / 'd'
    d.mkdir()
    socle = Socle(Appli(nom='essai', version='1.0.0', donnees=d, base=d / 'essai.sqlite', cle_passerelle='cle-test'))
    socle.acces.transport_oidc = httpx.MockTransport(handler)
    return socle.acces


def test_oidc_reponse_compressee_ou_trop_grosse_refusee(tmp_path):
    vus = []

    def h(req):
        vus.append(req.headers.get('accept-encoding'))
        if req.url.path == '/gzip':
            return httpx.Response(200, headers={'Content-Encoding': 'gzip'}, stream=Flux([BOMBE]))
        return httpx.Response(200, stream=Flux(_gros(4)))
    a = _acces(tmp_path, h)
    with pytest.raises(ValueError, match='compressée'):
        a._get_json('https://idp.exemple.lan/gzip')
    with pytest.raises(ValueError, match='trop grande'):
        a._get_json('https://idp.exemple.lan/gros')
    assert vus == ['identity', 'identity']


# ---------------------------------------------------------------------- mises à jour (ksocle.admin.maj)
def _maj(handler, source=None):
    from ksocle.admin.maj import Maj
    m = Maj('1.0.0', 'proprio/essai', 'essai', None)
    m.transport = httpx.MockTransport(handler)
    if source:
        m.source = lambda: source
    return m


@pytest.mark.parametrize('source', [
    {'type': 'github', 'depot': 'proprio/essai'},
    {'type': 'gitlab', 'url': 'https://gitlab.exemple.lan', 'projet': 'g/essai'},
    {'type': 'http', 'url': 'https://maj.exemple.lan/latest.json'},
], ids=['github', 'gitlab', 'http'])
@pytest.mark.parametrize('cas', ['gzip', 'gros'])
def test_maj_release_compressee_ou_trop_grosse_refusee(source, cas):
    vus = []

    def h(req):
        vus.append(req.headers.get('accept-encoding'))
        if cas == 'gzip':
            return httpx.Response(200, headers={'Content-Encoding': 'gzip'}, stream=FluxAsync([BOMBE]))
        return httpx.Response(200, stream=FluxAsync(_gros(8)))
    m = _maj(h, source)
    r = asyncio.run(m.verifier())
    assert vus == ['identity']
    assert not r['maj_disponible']
    assert ('compressée' if cas == 'gzip' else 'trop grande') in r['erreur']


def test_maj_release_normale_lue():
    corps = json.dumps({'tag_name': 'v1.2.0', 'html_url': 'https://github.com/proprio/essai/releases/v1.2.0',
                        'body': 'notes', 'assets': []}).encode()
    m = _maj(lambda req: httpx.Response(200, stream=FluxAsync([corps])))
    r = asyncio.run(m.verifier())
    assert r['erreur'] is None and r['derniere'] == '1.2.0' and r['maj_disponible']


def test_maj_annonce_compressee_refusee():
    from ksocle.admin.maj import Maj
    m = Maj('1.0.0', 'proprio/essai', 'essai', None)
    m.image = 'ghcr.io/proprio/essai'
    petit = gzip.compress(json.dumps({'image': m.image, 'version': '2.0.0', 'digest': 'sha256:' + 'a' * 64}).encode())

    def h(req):
        assert req.headers.get('accept-encoding') == 'identity'
        return httpx.Response(200, headers={'Content-Encoding': 'gzip'}, stream=FluxAsync([petit]))

    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(h), headers=lecture.ENTETES) as c:
            return await m._annonce(c, {'essai-2.0.0-image.json': 'https://forge/a'}, '2.0.0', ('forge',))
    assert asyncio.run(go()) is None


# ---------------------------------------------------------------------- alertes e-mail (OAuth, ksocle.admin.alertes)
def test_alertes_oauth_reponse_compressee_ou_trop_grosse_refusee(tmp_path):
    from ksocle.admin.alertes import Alertes
    vus = []

    def h(req):
        vus.append(req.headers.get('accept-encoding'))
        if b'gzip' in req.content:
            return httpx.Response(200, headers={'Content-Encoding': 'gzip'}, stream=Flux([BOMBE]))
        return httpx.Response(200, stream=Flux(_gros(4)))
    al = Alertes('essai', None, None, None)
    al.transport_oauth = httpx.MockTransport(h)
    c = {'oauth_tenant': 'organizations'}
    for quoi in ('gzip', 'gros'):
        with pytest.raises(Refus) as e:
            al._post('devicecode', c, {'client_id': 'x', 'scope': quoi})
        assert e.value.code == 503
    assert vus == ['identity', 'identity']
    al.transport_oauth = httpx.MockTransport(lambda req: httpx.Response(400, stream=Flux([b'{"error":"x"}'])))
    assert al._post('token', c, {}) == (400, {'error': 'x'})


# ---------------------------------------------------------------------- CVE (ksocle.cve, OSV et base Debian)
class _ReponseUrllib(io.BytesIO):
    def __init__(self, corps, entetes=None):
        super().__init__(corps)
        self.headers = entetes or {}

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def test_cve_osv_et_debian_bornes(monkeypatch, tmp_path):
    monkeypatch.setattr(cve, 'MAX_OSV_REPONSE', 1 << 20)
    monkeypatch.setattr(cve, '_ouvrir', lambda req, delai: _ReponseUrllib(b' ' * (2 << 20)))
    with pytest.raises(cve.ErreurCve) as e:
        cve.Client().json('https://api.osv.dev/v1/query', {'x': 1}, maximum=1 << 20)
    assert e.value.cle == 'securite.trop_gros'
    # base Debian annoncée gzip : octets compressés reçus bornés ; non compressée : octets bornés aussi
    monkeypatch.setattr(cve, 'MAX_DEBIAN_GZ', 1 << 20)
    monkeypatch.setattr(cve, '_ouvrir', lambda req, delai: _ReponseUrllib(b'\x1f\x8b' + b' ' * (2 << 20),
                                                                           {'Content-Encoding': 'gzip'}))
    dest = tmp_path / 'debian.json.gz'
    with pytest.raises(cve.ErreurCve) as e:
        cve.Client().telecharger('https://security-tracker.debian.org/tracker/data/json', dest)
    assert e.value.cle == 'securite.trop_gros' and not dest.exists() and not list(tmp_path.iterdir())
