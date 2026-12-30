# SPDX-License-Identifier: AGPL-3.0-or-later
"""Interface du menu d'aide (socle/aide.js, socle/aide.css, branchement dans socle.js) : sous node, adresses par
défaut identiques à ksocle.aide, adresses non https refusées, gabarits, textes FR / EN (mêmes clés), liens en nouvel
onglet échappés ; feuille de style (texte ≥ 12 px, focus visible, mouvement réduit, thème clair du menu sous la barre
noire) ; au navigateur (exemple web/charte/acces-exemple.html, API simulée, sans réseau) : ouverture au survol après
le délai d'intention et fermeture après le délai de sortie, clic, clic dehors, clavier (Entrée / Espace / flèches /
Début / Fin / lettre / Échap qui rend le focus / Tab qui ferme), toucher, rôles ARIA, contraste AA, adresses du
serveur, surcharges window.SOCLE.aide, maj() / detruire() qui rétablissent le lien d'origine."""
import functools
import http.server
import json
import re
import shutil
import subprocess
import threading
from pathlib import Path

import pytest

import ksocle
from ksocle.aide import ENTREES, liens_aide

WEB = Path(ksocle.chemin_web())
SOCLE = WEB / 'socle'
NODE = shutil.which('node')


def _node(code: str):
    r = subprocess.run([NODE, '-e', f"const K = require({json.dumps(str(SOCLE / 'aide.js'))}); {code}"],
                       capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout)


# ---------------------------------------------------------------------- aide.js sous node
@pytest.mark.skipif(not NODE, reason='node absent')
def test_defauts_identiques_au_serveur():
    v = _node("console.log(JSON.stringify([K.ENTREES, K.liensDefaut('monappli', 'fr'), K.liensDefaut('monappli', 'en'),"
              " K.liensDefaut('monappli', 'fr', 'https://docs.exemple.org/'), K.liensDefaut('Pas Bon', 'fr')]))")
    assert v[0] == list(ENTREES)
    assert v[1] == liens_aide('monappli', 'fr') and v[2] == liens_aide('monappli', 'en')
    assert v[3] == liens_aide('monappli', 'fr', base='https://docs.exemple.org/') and v[4] == {}


@pytest.mark.skipif(not NODE, reason='node absent')
def test_adresses_refusees_et_gabarits():
    v = _node("""console.log(JSON.stringify([
      ['javascript:alert(1)', 'JAVASCRIPT:x', 'http://a.exemple.org/', '//a.exemple.org/', 'data:text/html,x',
       'https://u:p@a.exemple.org/', 'https://a.exemple.org/"x', 'https:///x', ''].map(K.urlSure),
      K.urlSure('https://a.exemple.org/fr/'),
      K.resoudre('https://a.exemple.org/{langue}/{appli}/', 'monappli', 'en'),
      K.resoudre('https://a.exemple.org/{version}/', 'monappli', 'en'),
      K.resoudre({fr: 'https://a.exemple.org/fr/', en: 'https://a.exemple.org/en/'}, 'monappli', 'fr'),
      K.normaliser({kb: null, site: 'javascript:alert(1)', documentation: 'https://d.exemple.org/{langue}/'}, {appli: 'monappli', langue: 'fr'}),
      K.normaliser({fr: {site: 'https://s.exemple.org/'}, en: {}}, {appli: 'monappli', langue: 'fr', defauts: false}),
      K.normaliser(undefined, {appli: 'monappli', langue: 'en'}).map(x => x.id)]))""")
    refusees, ok, gabarit, inconnu, par_langue, mixte, serveur, ordre = v
    assert refusees == [None] * 9
    assert ok == 'https://a.exemple.org/fr/' and gabarit == 'https://a.exemple.org/en/monappli/' and inconnu is None
    assert par_langue == 'https://a.exemple.org/fr/'
    assert mixte == [{'id': 'prerequis', 'url': liens_aide('monappli', 'fr')['prerequis']},
                     {'id': 'documentation', 'url': 'https://d.exemple.org/fr/'}]      # site refusé, kb masquée
    assert serveur == [{'id': 'site', 'url': 'https://s.exemple.org/'}]                 # forme du serveur : absente = masquée
    assert ordre == list(ENTREES)


@pytest.mark.skipif(not NODE, reason='node absent')
def test_textes_et_rendu():
    v = _node("""console.log(JSON.stringify([Object.keys(K.TXT.fr).sort(), Object.keys(K.TXT.en).sort(), K.TXT,
      K.htmlEntrees([{id: 'site', url: 'https://a.exemple.org/?a=1&b=2'}, {id: 'kb', url: 'https://b.exemple.org/'}], 'en', '<b>x</b>'),
      Object.keys(K.ICONES).sort(), K.DELAI_OUVERTURE, K.DELAI_FERMETURE]))""")
    fr, en, txt, html, icones, d_ouv, d_ferm = v
    assert fr == en and all(txt['fr'].values()) and all(txt['en'].values())
    assert [txt['fr'][e] for e in ENTREES] == ['Site web de {nom}', 'Prérequis', 'Documentation', 'Base de connaissances']
    assert [txt['en'][e] for e in ENTREES] == ['{nom} website', 'Requirements', 'Documentation', 'Knowledge base']
    assert html.count('role="menuitem"') == 2 and html.count('target="_blank" rel="noopener noreferrer"') == 2
    assert html.count('role="none"') == 2 and 'tabindex="-1"' in html
    assert '&lt;b&gt;x&lt;/b&gt; website' in html and '<b>x</b>' not in html
    assert 'href="https://a.exemple.org/?a=1&amp;b=2"' in html and '(opens in a new tab)' in html
    assert set(icones) == {*ENTREES, 'externe', 'chevron'}
    assert 50 <= d_ouv <= 250 and 200 <= d_ferm <= 600


def test_icones_jeu_commun():
    js = (SOCLE / 'aide.js').read_text(encoding='utf-8')
    for d in re.findall(r"svg\('([^']+)'\)", js):
        assert '<path' in d or '<circle' in d
    assert 'class="ico" viewBox="0 0 24 24" aria-hidden="true"' in js
    code = re.sub(r'/\*.*?\*/', '', js, flags=re.S)
    assert not re.search(r'\b(?:NSX|vCenter|vSphere|Clarity)\b', code)
    assert 'innerHTML = origine.innerHTML' in js                      # même visuel que le lien d'origine


def test_css_regles():
    css = (SOCLE / 'aide.css').read_text(encoding='utf-8')
    tailles = [float(x) for x in re.findall(r'font-size:\s*([\d.]+)px', css)]
    assert tailles and min(tailles) >= 12
    assert ':focus-visible' in css and 'outline: 2px solid' in css
    red = css[css.index('@media (prefers-reduced-motion: reduce)'):]
    assert 'animation: none' in red and 'transition: none' in red
    assert ':root[data-theme="clair"] .topbar .ks-aide-menu {' in css   # menu clair sous la barre noire
    assert 'background: var(--surface)' in css


def test_socle_js_branche_le_menu():
    js = (SOCLE / 'socle.js').read_text(encoding='utf-8')
    assert 'function socleAide(reponse)' in js and "api('/api/v1/auth/methods', { publique: true })" in js
    assert 'KAide.monter(el, { appli, langue: lg, liens, defauts: false })' in js
    assert 'SOCLE.aide === false' in js and "document.querySelector('.topbar .brand')" in js
    page = (WEB / 'charte' / 'acces-exemple.html').read_text(encoding='utf-8')
    assert page.index('../socle/aide.js') < page.index('../socle/socle.js') and '../socle/aide.css' in page
    for f in ('setup-exemple.html', 'exemple.html'):
        p = (WEB / 'charte' / f).read_text(encoding='utf-8')
        assert '../socle/aide.js' in p and 'data-ks-aide="exemple"' in p and '<script>' not in p


# ---------------------------------------------------------------------- au navigateur (exemple de la charte)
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


def _page(nav, query='lang=fr', **ctx):
    b, base = nav
    c = b.new_context(**({'viewport': {'width': 1280, 'height': 760}} | ctx))
    pg = c.new_page()
    erreurs = []
    pg.on('pageerror', lambda e: erreurs.append(str(e)))
    pg.goto(f'{base}?{query}#/access')
    pg.wait_for_selector('.ks-aide-btn')
    return c, pg, erreurs


def _ouvert(pg):
    return pg.get_attribute('.ks-aide-btn', 'aria-expanded') == 'true' and pg.locator('.ks-aide-menu').is_visible()


def test_survol_delais_et_clic(nav):
    c, pg, erreurs = _page(nav)
    try:
        b = pg.locator('.ks-aide-btn')
        assert b.get_attribute('aria-haspopup') == 'menu' and b.get_attribute('aria-controls') == pg.get_attribute('.ks-aide-menu', 'id')
        assert pg.get_attribute('.ks-aide-menu', 'role') == 'menu' and pg.get_attribute('.ks-aide-menu', 'aria-label')
        assert pg.locator('.topbar a.brand').count() == 0 and not _ouvert(pg)
        box = b.bounding_box()
        pg.mouse.move(box['x'] + 30, box['y'] + 20)
        assert not _ouvert(pg)                                       # délai d'intention
        pg.wait_for_selector('.ks-aide-menu:not([hidden])', timeout=2000)
        assert pg.evaluate("!document.activeElement.closest('.ks-aide-menu')")      # le survol ne vole pas le focus
        pg.mouse.click(box['x'] + 30, box['y'] + 20)                 # ouvert au survol : le clic le garde ouvert
        assert _ouvert(pg)
        pg.mouse.move(box['x'] + 40, box['y'] + 70)                  # vers le menu en passant par le pont
        pg.mouse.move(1000, 600)
        pg.wait_for_timeout(100)
        assert _ouvert(pg)                                           # délai anti-tremblement
        pg.mouse.move(box['x'] + 30, box['y'] + 20)                  # retour avant la fin du délai : reste ouvert
        pg.wait_for_timeout(500)
        assert _ouvert(pg)
        pg.mouse.move(1000, 600)
        pg.wait_for_selector('.ks-aide-menu', state='hidden', timeout=2000)
        pg.mouse.click(box['x'] + 30, box['y'] + 20)                 # clic : ouvre ; second clic : ferme
        assert _ouvert(pg)
        pg.mouse.click(box['x'] + 30, box['y'] + 20)
        assert not _ouvert(pg)
        pg.mouse.click(box['x'] + 30, box['y'] + 20)
        pg.mouse.click(700, 400)                                     # clic dehors
        assert not _ouvert(pg)
        assert not erreurs, erreurs
    finally:
        c.close()


def test_clavier(nav):
    c, pg, erreurs = _page(nav, 'lang=en')
    try:
        actif = lambda: pg.evaluate('document.activeElement.dataset.aide || document.activeElement.className')  # noqa: E731
        pg.keyboard.press('Tab')
        assert 'ks-aide-btn' in actif()
        for touche, attendu in (('Enter', 'site'), ('ArrowDown', 'prerequis'), ('ArrowUp', 'site'), ('ArrowUp', 'kb'),
                                ('Home', 'site'), ('End', 'kb'), ('ArrowDown', 'site'), ('d', 'documentation'),
                                ('k', 'kb')):
            if len(touche) == 1:
                pg.wait_for_timeout(700)                             # lettres séparées : nouvelle recherche
            pg.keyboard.press(touche)
            assert actif() == attendu, (touche, actif())
        roving = pg.eval_on_selector_all('.ks-aide-item', 'l => l.map(a => a.tabIndex)')
        assert roving == [-1, -1, -1, 0]
        pg.keyboard.press('Escape')
        assert not _ouvert(pg) and 'ks-aide-btn' in actif()          # Échap rend le focus au bouton
        pg.keyboard.press(' ')
        assert _ouvert(pg) and actif() == 'site'
        pg.keyboard.press('Escape')
        pg.keyboard.press('ArrowUp')
        assert _ouvert(pg) and actif() == 'kb'
        pg.keyboard.press('Escape')
        pg.keyboard.press('ArrowDown')
        pg.keyboard.press('Tab')                                     # Tab sort et ferme
        pg.wait_for_selector('.ks-aide-menu', state='hidden', timeout=2000)
        assert pg.evaluate("!document.querySelector('.ks-aide').contains(document.activeElement)")
        # Entrée suit le lien dans un nouvel onglet, sans window.opener (page servie localement : aucun accès réseau)
        c.route('https://github.com/**', lambda r: r.fulfill(status=200, content_type='text/html', body='<!DOCTYPE html><p>ok</p>'))
        pg.locator('.ks-aide-btn').focus()
        pg.keyboard.press('Enter')
        with c.expect_page() as onglet:
            pg.keyboard.press('Enter')
        onglet.value.wait_for_load_state()
        assert onglet.value.url == 'https://github.com/komavil/exemple'
        assert onglet.value.evaluate('window.opener') is None        # noopener
        onglet.value.close()
        pg.wait_for_selector('.ks-aide-menu', state='hidden', timeout=2000)
        assert not erreurs, erreurs
    finally:
        c.close()


def test_toucher(nav):
    c, pg, erreurs = _page(nav, 'lang=fr', viewport={'width': 390, 'height': 844}, is_mobile=True, has_touch=True)
    try:
        pg.tap('.ks-aide-btn')
        assert _ouvert(pg)
        r = pg.evaluate("(() => { const r = document.querySelector('.ks-aide-menu').getBoundingClientRect(); return [r.left, r.right, innerWidth]; })()")
        assert r[0] >= 0 and r[1] <= r[2]                            # menu entier à l'écran
        pg.tap('.ks-aide-btn')
        assert not _ouvert(pg)
        pg.tap('.ks-aide-btn')
        pg.tap('#page')
        assert not _ouvert(pg)
        assert not erreurs, erreurs
    finally:
        c.close()


MESURES = """() => {
  const lum = c => { const [r, g, b] = c.match(/[\\d.]+/g).slice(0, 3).map(Number).map(v => { v /= 255; return v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4; });
                     return 0.2126 * r + 0.7152 * g + 0.0722 * b; };
  const ratio = (a, b) => { const [x, y] = [lum(a), lum(b)].sort((p, q) => q - p); return (x + 0.05) / (y + 0.05); };
  const menu = document.querySelector('.ks-aide-menu'), fond = getComputedStyle(menu).backgroundColor;
  const els = Array.from(menu.querySelectorAll('.ks-aide-lib'));
  return { fond, tailles: els.map(e => parseFloat(getComputedStyle(e).fontSize)),
           contrastes: els.map(e => ratio(getComputedStyle(e).color, fond)),
           ext: ratio(getComputedStyle(menu.querySelector('.ks-aide-ext')).color, fond),
           produit: ratio(getComputedStyle(document.querySelector('.ks-aide-btn .product')).color, 'rgb(0, 0, 0)'),
           chevron: ratio(getComputedStyle(document.querySelector('.ks-aide-chevron')).color, 'rgb(0, 0, 0)'),
           libs: els.map(e => e.textContent), sr: menu.querySelector('.ks-aide-sr').textContent };
}"""


@pytest.mark.parametrize('schema, lg', [('light', 'fr'), ('dark', 'fr'), ('light', 'en'), ('dark', 'en')])
def test_themes_langues_contraste(nav, schema, lg):
    c, pg, erreurs = _page(nav, f'lang={lg}', color_scheme=schema, reduced_motion='reduce')
    try:
        pg.click('.ks-aide-btn')
        m = pg.evaluate(MESURES)
        assert m['fond'] == ('rgb(255, 255, 255)' if schema == 'light' else 'rgb(33, 51, 59)')   # suit le thème
        assert min(m['tailles']) >= 12 and min(m['contrastes']) >= 4.5 and m['ext'] >= 4.5, m
        assert m['produit'] >= 4.5 and m['chevron'] >= 4.5, m
        assert m['libs'] == (['Site web de exemple', 'Prérequis', 'Documentation', 'Base de connaissances'] if lg == 'fr'
                             else ['exemple website', 'Requirements', 'Documentation', 'Knowledge base'])
        assert m['sr'] == ("(s'ouvre dans un nouvel onglet)" if lg == 'fr' else '(opens in a new tab)')
        hrefs = pg.eval_on_selector_all('.ks-aide-item', 'l => l.map(a => [a.href, a.target, a.rel])')
        assert [h[0] for h in hrefs] == list(liens_aide('exemple', lg).values())
        assert all(h[1:] == ['_blank', 'noopener noreferrer'] for h in hrefs)
        assert pg.evaluate("getComputedStyle(document.querySelector('.ks-aide-menu')).animationName") == 'none'
        assert not erreurs, erreurs
    finally:
        c.close()


def test_adresses_du_serveur_et_surcharges_page(nav):
    c, pg, erreurs = _page(nav, 'lang=fr&aide=serveur')
    try:
        ids = pg.eval_on_selector_all('.ks-aide-item', 'l => l.map(a => [a.dataset.aide, a.href])')
        assert ids == [['site', 'https://docs.exemple.org/fr/exemple/'],
                       ['prerequis', 'https://docs.exemple.org/fr/exemple/prerequis/'],
                       ['documentation', 'https://docs.exemple.org/fr/manuels/exemple/']]
        # SOCLE.aide : surcharge côté page (gabarit, masquage, adresse refusée), puis false = pas de menu
        pg.evaluate("""() => { SOCLE.aide = { site: 'https://www.exemple.org/{langue}/{appli}/', prerequis: null,
                                               documentation: 'javascript:alert(1)' }; socleAide(null); }""")
        ids = pg.eval_on_selector_all('.ks-aide-item', 'l => l.map(a => [a.dataset.aide, a.href])')
        assert ids == [['site', 'https://www.exemple.org/fr/exemple/'], ['kb', 'https://github.com/komavil/exemple/issues']]
        pg.evaluate("() => { SOCLE.aide = false; }")
        assert pg.evaluate('socleAide(null)') is None
        assert not erreurs, erreurs
    finally:
        c.close()


def test_maj_et_detruire_retablissent_le_lien(nav):
    c, pg, erreurs = _page(nav)
    try:
        r = pg.evaluate("""() => {
          const k = KAide.instance(document.querySelector('.topbar .ks-aide'));
          const avant = !!document.querySelector('.topbar .ks-aide');
          k.maj({ fr: {}, en: {} });                 // forme du serveur sans entrée : lien d'origine rétabli
          const vide = [!!document.querySelector('.topbar .ks-aide'), document.querySelector('.topbar a.brand').getAttribute('href')];
          k.maj({ fr: { kb: 'https://kb.exemple.org/' }, en: {} });
          const un = Array.from(document.querySelectorAll('.ks-aide-item')).map(a => a.dataset.aide);
          k.detruire();
          return [avant, vide, un, !!document.querySelector('.topbar .ks-aide'), !!document.querySelector('.topbar a.brand')];
        }""")
        assert r == [True, [False, '#/access'], ['kb'], False, True]
        pg.evaluate('socleAide(null)')                                # remonté par le socle
        assert pg.locator('.topbar .ks-aide-item').count() == 4
        assert not erreurs, erreurs
    finally:
        c.close()
