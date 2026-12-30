# SPDX-License-Identifier: AGPL-3.0-or-later
"""Barre d'onglets d'Administration › Accès & sécurité aux largeurs de la charte (1280 et 1024 px), au navigateur
(exemple web/charte/acces-exemple.html, API simulée, sans réseau) : une seule ligne, aucun onglet ni la page ne
débordent hors de la zone de contenu, la barre défile quand la place manque avec un fondu du côté caché, l'onglet choisi
au clavier (flèches, Début / Fin) ou par l'adresse est ramené entièrement dans la vue, focus visible, largeur des
onglets identique sélectionnés ou non (le gras ne décale rien), clair / sombre, français / anglais."""
import functools
import http.server
import threading
from pathlib import Path

import pytest

import ksocle

WEB = Path(ksocle.chemin_web())


@pytest.fixture(scope='module')
def nav():
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        pytest.skip('playwright absent')

    class Muet(http.server.SimpleHTTPRequestHandler):
        def log_message(self, *a):
            pass

    srv = http.server.ThreadingHTTPServer(('127.0.0.1', 0), functools.partial(Muet, directory=str(WEB)))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    with sync_playwright() as p:
        try:
            b = p.chromium.launch()
        except Exception as e:                              # Chromium non installé
            srv.shutdown()
            pytest.skip(f'chromium absent : {e}')
        yield b, f'http://127.0.0.1:{srv.server_port}/charte/acces-exemple.html'
        b.close()
    srv.shutdown()


MESURE = """() => {
  const l = document.querySelector('[role="tablist"]'), b = l.getBoundingClientRect();
  const tabs = [...l.querySelectorAll('[role="tab"]')].map(x => { const r = x.getBoundingClientRect();
    return { id: x.dataset.onglet, g: r.left, d: r.right, h: r.top, w: r.width }; });
  const a = l.querySelector('[aria-selected="true"]');
  return { g: b.left, d: b.right, sw: l.scrollWidth, cw: l.clientWidth, sl: l.scrollLeft, cls: [...l.classList],
           doc: document.documentElement.scrollWidth, vw: innerWidth, tabs, actif: a && a.dataset.onglet,
           focus: document.activeElement && document.activeElement.dataset.onglet,
           outline: getComputedStyle(document.activeElement).outlineStyle };
}"""


def _page(nav, largeur, schema, lg, onglet=None):
    b, base = nav
    c = b.new_context(viewport={'width': largeur, 'height': 800}, color_scheme=schema, locale=lg)
    pg = c.new_page()
    erreurs = []
    pg.on('pageerror', lambda e: erreurs.append(str(e)))
    pg.goto(f'{base}?lang={lg}#/access' + (f'?onglet={onglet}' if onglet else ''))
    pg.wait_for_selector('.onglet-nb')                      # pastilles d'état remplies
    pg.wait_for_timeout(150)
    return c, pg, erreurs


def _dans_la_vue(m, id_):
    t = next(x for x in m['tabs'] if x['id'] == id_)
    return t['g'] >= m['g'] - 0.5 and t['d'] <= m['d'] + 0.5


@pytest.mark.parametrize('largeur', [1280, 1024])
@pytest.mark.parametrize('schema,lg', [('light', 'fr'), ('dark', 'en'), ('light', 'en'), ('dark', 'fr')])
def test_onglets_une_ligne_et_dans_la_vue(nav, largeur, schema, lg):
    c, pg, erreurs = _page(nav, largeur, schema, lg)
    try:
        m = pg.evaluate(MESURE)
        assert m['doc'] <= m['vw'], m                                    # la page ne déborde pas
        assert len({round(x['h']) for x in m['tabs']}) == 1, m           # une seule ligne
        assert m['d'] <= m['vw'] and m['actif'] == 'comptes' and _dans_la_vue(m, 'comptes')
        deborde = m['sw'] > m['cw'] + 1
        assert ('deb-d' in m['cls']) == deborde and 'deb-g' not in m['cls'], m
        largeurs = {x['id']: x['w'] for x in m['tabs']}
        # clavier : Fin = dernier onglet, entièrement visible, focus visible ; aucun onglet ne change de largeur
        pg.locator('[role="tab"][aria-selected="true"]').focus()
        pg.keyboard.press('End')
        m = pg.evaluate(MESURE)
        assert m['actif'] == m['focus'] == 'sessions' and _dans_la_vue(m, 'sessions'), m
        assert m['outline'] == 'solid', m
        assert {x['id']: x['w'] for x in m['tabs']} == pytest.approx(largeurs, abs=0.5)
        assert ('deb-g' in m['cls']) == deborde and 'deb-d' not in m['cls'], m
        # flèches : chaque onglet atteint est entièrement visible, retour circulaire au premier
        for attendu in ('comptes', 'totp', 'oidc', 'ad', 'jetons'):
            pg.keyboard.press('ArrowRight')
            m = pg.evaluate(MESURE)
            assert m['actif'] == attendu and _dans_la_vue(m, attendu), (attendu, m)
        pg.keyboard.press('Home')
        m = pg.evaluate(MESURE)
        assert m['actif'] == 'comptes' and _dans_la_vue(m, 'comptes') and m['sl'] == 0, m
        assert not erreurs, erreurs
    finally:
        c.close()


def test_onglet_de_l_adresse_ramene_dans_la_vue(nav):
    c, pg, erreurs = _page(nav, 1024, 'dark', 'fr', onglet='sessions')
    try:
        m = pg.evaluate(MESURE)
        assert m['actif'] == 'sessions' and _dans_la_vue(m, 'sessions') and m['sl'] > 0, m
        assert 'deb-g' in m['cls'], m
        assert not erreurs, erreurs
    finally:
        c.close()


def test_feuille_de_style():
    css = (WEB / 'socle' / 'socle.css').read_text(encoding='utf-8')
    assert 'flex-wrap: nowrap' in css and 'overflow-x: auto' in css             # défile, ne passe pas à la ligne
    assert '.socle-onglet:focus-visible { outline: 2px solid var(--focus)' in css
    assert 'content: attr(data-texte) / ""' in css                               # réserve du gras, muette
