# SPDX-License-Identifier: AGPL-3.0-or-later
"""ksocle.cache : `Cache-Control: no-cache` sur /static/* et la page d'entrée (fichiers d'une ancienne version gardés
en cache heuristique après une mise à jour), revalidation 304 conservée, en-tête déjà posé respecté, API intacte."""
import pytest

pytest.importorskip('fastapi')
pytest.importorskip('httpx')

from fastapi import FastAPI  # noqa: E402
from fastapi.responses import FileResponse, JSONResponse  # noqa: E402
from fastapi.staticfiles import StaticFiles  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from ksocle.cache import CacheRevalidation, concerne, installer_cache  # noqa: E402


def appli(tmp_path, **kw):
    st = tmp_path / 'static'
    (st / 'pages').mkdir(parents=True)
    (st / 'pages' / 'ports.js').write_text('console.log(1)')
    (st / 'index.html').write_text('<!doctype html><title>x</title>')
    app = FastAPI()

    @app.get('/')
    def index():
        return FileResponse(st / 'index.html')

    @app.get('/api/v1/x')
    def api():
        return {'ok': True}

    @app.get('/static/immuable.js')
    def immuable():
        return JSONResponse({}, headers={'Cache-Control': 'max-age=31536000, immutable'})

    app.mount('/static', StaticFiles(directory=st), name='static')
    installer_cache(app, **kw)
    return TestClient(app)


def test_static_et_page_d_entree_revalides(tmp_path):
    c = appli(tmp_path)
    r = c.get('/static/pages/ports.js')
    assert r.status_code == 200 and r.headers['cache-control'] == 'no-cache'
    assert r.headers.get('etag') and r.headers.get('last-modified')
    assert c.get('/').headers['cache-control'] == 'no-cache'


def test_304_garde_no_cache(tmp_path):
    c = appli(tmp_path)
    etag = c.get('/static/pages/ports.js').headers['etag']
    r = c.get('/static/pages/ports.js', headers={'If-None-Match': etag})
    assert r.status_code == 304 and r.content == b'' and r.headers['cache-control'] == 'no-cache'


def test_api_intacte_et_entete_existant_conserve(tmp_path):
    c = appli(tmp_path)
    assert 'cache-control' not in c.get('/api/v1/x').headers
    assert c.get('/static/immuable.js').headers['cache-control'] == 'max-age=31536000, immutable'


def test_prefixes_et_pages_reglables(tmp_path):
    c = appli(tmp_path, prefixes=('/autre/',), pages=('/index.html',))
    assert 'cache-control' not in c.get('/static/pages/ports.js').headers
    assert concerne('/plugin/ui/main.js', ('/static/', '/plugin/ui/'), ('/',))
    assert not concerne('/staticx', ('/static/',), ('/',))


def test_middleware_asgi_pur_ignore_les_websockets():
    import asyncio
    vus = []

    async def app(scope, receive, send):
        vus.append(scope['type'])

    asyncio.run(CacheRevalidation(app)({'type': 'websocket', 'path': '/static/x'}, None, None))
    assert vus == ['websocket']
