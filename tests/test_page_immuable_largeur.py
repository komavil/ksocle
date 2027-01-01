# SPDX-License-Identifier: AGPL-3.0-or-later
"""Page « Système immuable » à 390 et 1280 px dans Firefox (vrais styles et scripts, API simulée, sans réseau) : rien ne déborde, en
français et en anglais, en clair et en sombre ; carte « Certificat HTTPS » : import confirmé, corps envoyé, refus affiché."""
import base64
import functools
import http.server
import json
import os
import shutil
import threading
from pathlib import Path

import pytest

import ksocle
from navigateur import Firefox
from test_page_immuable import ETAT, VERSIONS

WEB = Path(ksocle.chemin_web())
CERTIFICAT = {'sujet': 'CN=appli-01a.exemple.lan,O=konfora appliance', 'emetteur': 'CN=appli-01a.exemple.lan,O=konfora appliance', 'autosigne': True,
              'debut': '2026-12-01 10:00:00Z', 'fin': '2029-03-05 10:00:00Z', 'noms': ['192.0.2.10', 'appli-01a', 'appli-01a.exemple.lan'], 'sha256': ':'.join(['AB'] * 32)}
API = """
window.ENVOIS = [];
window.api = async (chemin, o = {}) => {
  if (o.method) { ENVOIS.push([o.method, chemin, o.body]); if (o.body.secret === 'faux') throw new Error('refusé'); return { change: true }; }
  return { '/api/v1/immuable': %s, '/api/v1/immuable/config': %s, '/api/v1/immuable/maj': { envoyes: [] }, '/api/v1/immuable/certificat': %s }[chemin] || {};
};
"""
MESURE = """const d = document.getElementById('f').contentDocument, w = d.defaultView.innerWidth;
return { page: d.documentElement.scrollWidth, w, theme: d.documentElement.dataset.theme, texte: d.getElementById('im-zone').innerText,
  trop: [...d.querySelectorAll('#page *')].filter(e => e.getClientRects().length && !e.closest('.tbl-wrap') && !e.closest('pre') && !e.classList.contains('sr-only') && e.getBoundingClientRect().right > (e.closest('.card-body') || d.body).getBoundingClientRect().right + 1)
    .map(e => e.tagName + '.' + e.className + ' ' + e.textContent.slice(0, 60)) };"""


@pytest.fixture(scope='module')
def nav(tmp_path_factory):
    if not shutil.which('firefox'):
        pytest.skip('firefox absent')
    page = (WEB / 'charte/voies-exemple.html').read_text(encoding='utf-8').replace('voies-exemple.js', '/api-simulee.js').replace(
        '</head>', '<script src="/appliance/immuable.js"></script></head>')
    config = {'versions': VERSIONS, 'courante': {'n': 3, 'config': {'syslog': '', 'langue': 'fr'}}}
    fabriques = {'/charte/immuable.html': page, '/api-simulee.js': API % tuple(json.dumps(x) for x in (ETAT, config, CERTIFICAT)),
                 '/cadre.html': '<!DOCTYPE html><body style="margin:0"><iframe id="f" style="border:0;height:5200px"></iframe>'}

    class Serveur(http.server.SimpleHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            t = fabriques.get(self.path.split('?')[0])
            if t is None:
                return super().do_GET()
            b = t.encode()
            self.send_response(200)
            self.send_header('Content-Type', 'text/javascript' if self.path.endswith('.js') else 'text/html; charset=utf-8')
            self.send_header('Content-Length', str(len(b)))
            self.end_headers()
            self.wfile.write(b)
    srv = http.server.ThreadingHTTPServer(('127.0.0.1', 0), functools.partial(Serveur, directory=str(WEB)))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    f = Firefox(tmp_path_factory.mktemp('firefox'))
    yield f, f'http://127.0.0.1:{srv.server_port}'
    f.fermer()
    srv.shutdown()


def ouvrir(nav, largeur, theme, lg):
    f, base = nav
    f.ouvrir(f'{base}/cadre.html')
    r = f.js(f"""localStorage.setItem('exemple.theme', '{theme}'); localStorage.setItem('exemple.lang', '{lg}');
const c = document.getElementById('f'); c.style.width = '{largeur}px'; c.src = '/charte/immuable.html?lang={lg}#/immuable';
for (let i = 0; i < 200; i++) {{ await new Promise(r => setTimeout(r, 50)); if (c.contentDocument && c.contentDocument.querySelector('[data-crt]')) return 'ok'; }}
return 'page jamais rendue : ' + (c.contentDocument.body.innerText || '').slice(0, 500);""")
    assert r == 'ok', r
    return f


@pytest.mark.parametrize('largeur', [390, 1280])
@pytest.mark.parametrize('theme', ['clair', 'sombre'])
@pytest.mark.parametrize('lg', ['fr', 'en'])
def test_rien_ne_deborde(nav, largeur, theme, lg):
    f = ouvrir(nav, largeur, theme, lg)
    m = f.js(MESURE)
    if os.environ.get('CAPTURES'):
        i = f('WebDriver:TakeScreenshot', {'id': None, 'full': True})['value']
        (Path(os.environ['CAPTURES']) / f'immuable-{largeur}-{theme}-{lg}.png').write_bytes(base64.b64decode(i))
    assert m['theme'] == theme and m['w'] == largeur
    assert ('bound by the UUID and the binding token' if lg == 'en' else 'jeton de liaison') in m['texte']
    assert not m['trop'] and m['page'] <= largeur, m


def test_blocs_d_une_carte_espaces(nav):
    """Note, champ, tableau, boutons d'une même carte : jamais collés."""
    f = ouvrir(nav, 1280, 'clair', 'fr')
    colles = f.js("""const d = document.getElementById('f').contentDocument, vus = [];
for (const c of d.querySelectorAll('#im-zone .card-body')) {
  const l = [...c.children].filter(e => e.getBoundingClientRect().height);
  l.slice(1).forEach((e, i) => { const y = e.getBoundingClientRect().top - l[i].getBoundingClientRect().bottom;
    if (y < 10 || y > 24) vus.push([Math.round(y), l[i].className, e.className]); });
}
return vus;""")
    assert colles == []


def test_import_d_un_certificat(nav):
    f = ouvrir(nav, 1280, 'clair', 'en')
    r = f.js("""const w = document.getElementById('f').contentWindow, d = w.document, tour = () => new Promise(r => setTimeout(r, 100)), vus = [];
for (const secret of ['faux', 'bon']) {
  d.querySelector('[data-crt="importer"]').click(); await tour();
  d.querySelector('#im-crt-c').value = 'CERT'; d.querySelector('#im-crt-k').value = 'CLE';
  d.querySelector('#imc-m').value = 'appli-01a'; d.querySelector('#imc-s').value = secret;
  d.querySelector('.dlg form button[type=submit]').click(); await tour(); await tour();
  vus.push([...d.querySelectorAll('.toast')].map(x => x.textContent).join(' '));
}
return [w.ENVOIS, vus];""")
    envois, vus = r
    attendu = {'machine': 'appli-01a', 'certificat': 'CERT', 'cle': 'CLE'}
    assert envois == [['POST', '/api/v1/immuable/certificat', {**attendu, 'secret': x}] for x in ('faux', 'bon')]
    assert 'Refusé' in vus[0] and 'Certificate replaced' in vus[1]


def test_extinction_pas_proposee_pendant_une_restauration(nav):
    f = ouvrir(nav, 1280, 'clair', 'en')
    envois, fenetres, dit = f.js("""const w = document.getElementById('f').contentWindow, d = w.document, a = w.api;
w.api = async (c, o) => (c.endsWith('/voie') ? { intouchables: ['restore in progress'] } : a(c, o));
d.querySelector('[data-eteindre]').click(); await new Promise(r => setTimeout(r, 200));
return [w.ENVOIS, d.querySelectorAll('.dlg').length, [...d.querySelectorAll('.toast')].map(x => x.textContent).join(' ')];""")
    assert envois == [] and fenetres == 0 and 'restore in progress: wait for it to finish' in dit


def test_extinction(nav):
    """Confirmée à chaque fois ; interrompre ce qui tourne est un choix à part, jamais coché d'avance."""
    f = ouvrir(nav, 1280, 'clair', 'fr')
    envois, dit = f.js("""const w = document.getElementById('f').contentWindow, d = w.document, tour = () => new Promise(r => setTimeout(r, 100));
for (const forcer of [false, true]) {
  d.querySelector('[data-eteindre]').click(); await tour();
  if (d.querySelector('#im-et-f').checked) return [['coché d\\'avance'], ''];
  d.querySelector('#im-et-f').checked = forcer;
  d.querySelector('#imc-m').value = 'appli-01a'; d.querySelector('#imc-s').value = 'bon';
  d.querySelector('.dlg form button[type=submit]').click(); await tour(); await tour();
}
return [w.ENVOIS, [...d.querySelectorAll('.toast')].map(x => x.textContent).join(' ')];""")
    assert envois == [['POST', '/api/v1/immuable/eteindre', {'machine': 'appli-01a', 'secret': 'bon', 'forcer': x}] for x in (False, True)]
    assert "la machine s'arrête" in dit


@pytest.mark.parametrize('etape, garde, ote', [('maj', '#im-src', ()), ('syslog', '#im-sl', ('#im-dist', '[data-voir]'))])
def test_etape_de_l_assistant_une_seule_carte(nav, etape, garde, ote):
    """Étapes « Mises à jour » et « Syslog » : leur réglage seul, ni « Éteindre » ni « Réinitialiser »."""
    f = ouvrir(nav, 1280, 'clair', 'fr')
    vus = f.js(f"""const w = document.getElementById('f').contentWindow, d = w.document, app = d.createElement('div');
d.getElementById('im-zone').id = 'avant'; d.body.append(app);
w.ecranImmuable(app, {{ etape: '{etape}', integre: true, signal: null, actif: () => true, intervalle() {{}}, surNettoyage() {{}} }});
for (let i = 0; i < 100 && !app.querySelector('[data-crt]'); i++) await new Promise(r => setTimeout(r, 50));
const vu = s => [...app.querySelectorAll(s)].some(e => e.getClientRects().length);
return {{ cartes: [...app.querySelectorAll('.card')].filter(e => e.getClientRects().length).length, titre: vu('h1'),
  garde: vu('{garde}'), ote: {list(ote)!r}.filter(vu), danger: vu('[data-eteindre], [data-reinit]') }};""")
    assert vus == {'cartes': 1, 'titre': False, 'garde': True, 'ote': [], 'danger': False}, vus
