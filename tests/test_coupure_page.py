# SPDX-License-Identifier: AGPL-3.0-or-later
"""Interface de la coupure automatique (Administration › Sécurité › Coupure automatique, bandeau global, page 503) :
textes FR / EN (mêmes clés, chaque clé écrite dans socle.js présente, chaque erreur de surveillance et chaque seuil
traduits), onglet déclaré, page 503 neutre (aucun script, aucune ressource, aucun détail de la faille) ; au navigateur
(exemple web/charte/acces-exemple.html, API simulée, sans réseau) : interrupteur désactivé par défaut et avertissement
en gras, activation avec case « accès à la console » puis mot de passe redemandé, réglages figés pendant une attente,
bandeau global en attente seulement, vue réduite d'un opérateur, identifiants venus de l'API échappés."""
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
from ksocle import coupure as C

WEB = Path(ksocle.chemin_web())
SOCLE = WEB / 'socle'
NODE = shutil.which('node')


def _textes():
    js = ("global.document = { documentElement: { dataset: {} } }; global.I18N = { fr: {}, en: {} };"
          f"eval(require('fs').readFileSync({json.dumps(str(SOCLE / 'i18n.js'))}, 'utf8'));"
          "console.log(JSON.stringify(I18N));")
    r = subprocess.run([NODE, '-e', js], capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout)


# ---------------------------------------------------------------------- textes et déclarations
@pytest.mark.skipif(not NODE, reason='node absent')
def test_textes_coupure_fr_en():
    i = _textes()
    fr, en = i['fr'], i['en']
    assert {k for k in fr if k.startswith('cp.')} == {k for k in en if k.startswith('cp.')}
    js = (SOCLE / 'socle.js').read_text(encoding='utf-8')
    utilisees = set(re.findall(r"'(cp\.[a-z0-9_]+)'", js)) - set(re.findall(r"'(cp\.[a-z0-9_]+)'\s*\+", js))
    assert utilisees and not sorted(k for k in utilisees if k not in fr)
    erreurs = re.search(r"const CP_ERREURS = \[(.*?)\];", js).group(1)
    for e in re.findall(r"'([a-z_]+)'", erreurs):
        assert fr.get('cp.err_' + e) and en.get('cp.err_' + e), e
    for s in C.SEUILS:
        assert fr.get('cp.seuil_' + s) and en.get('cp.seuil_' + s), s
    for o in ('attente', 'hors_ligne', 'ok', 'jamais', 'inactive'):
        assert fr.get('cp.o_' + o) and en.get('cp.o_' + o), o
    assert fr['sec.o_coupure'] == 'Coupure automatique' and en['sec.o_coupure'] == 'Automatic shut-off'
    assert 'console' in fr['cp.avert'] and 'console' in en['cp.avert']
    assert 'congés' in fr['cp.emails_aide'] and 'holidays' in en['cp.emails_aide']
    # bandeau « interface coupée » : aucun mot sur la cause
    for k in ('cp.b_coupee', 'cp.b_coupee_texte'):
        for t in (fr[k], en[k]):
            assert 'CVE' not in t and 'module' not in t.lower(), t


def test_onglet_et_routes_declares():
    js = (SOCLE / 'socle.js').read_text(encoding='utf-8')
    assert "{ id: 'coupure', cle: 'sec.o_coupure' }" in js
    for route in ("'/api/v1/security/cutoff'", "'/api/v1/security/cutoff/check'", "'/api/v1/security/cutoff/test-email'"):
        assert route in js, route
    assert 'setTimeout(suivreCoupure, 0)' in js and 'suivreCoupure();' in js
    code = re.sub(r'/\*.*?\*/', '', js, flags=re.S)
    assert not re.search(r'\b(?:NSX|vCenter|Clarity)\b', code)


def test_page_503_neutre_et_autonome():
    p = (SOCLE / 'coupure.html').read_text(encoding='utf-8')
    bas = p.lower()
    assert '<script' not in bas and 'src=' not in bas and 'href=' not in bas and 'url(' not in bas
    assert 'CVE' not in p and 'module de connexion' not in bas and 'login module' not in bas
    assert 'console' in bas and 'prefers-color-scheme: dark' in p and 'lang="en"' in p
    assert not re.search(r'\d{4}-\d{2}-\d{2}', p)
    assert 'exemple' not in bas and 'kstore' not in bas          # page commune : aucun nom d'appli
    assert C.page_coupure() == (SOCLE / 'coupure.html').read_bytes()


# ---------------------------------------------------------------------- au navigateur
@pytest.fixture(scope='module')
def page():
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
            nav = p.chromium.launch()
        except Exception as e:                              # Chromium non installé
            srv.shutdown()
            pytest.skip(f'chromium absent : {e}')
        pg = nav.new_page(viewport={'width': 1280, 'height': 900})
        erreurs = []
        pg.on('pageerror', lambda e: erreurs.append(str(e)))
        yield pg, f'http://127.0.0.1:{srv.server_port}/charte/acces-exemple.html', erreurs
        nav.close()
    srv.shutdown()


def _ouvrir(pg, base, q, ancre='#/security?onglet=coupure'):
    pg.goto('about:blank')
    pg.goto(f'{base}?{q}{ancre}')
    if 'coupure' in ancre:
        pg.wait_for_selector('#se-cp .cp-grille')


def test_desactivee_par_defaut_puis_activation(page):
    pg, base, erreurs = page
    _ouvrir(pg, base, 'lang=fr&coupure=inactive&smtp=1')
    assert pg.get_attribute('#se-t-coupure', 'aria-selected') == 'true'
    assert not pg.is_checked('#se-cp-actif') and pg.locator('.cp-avert b').count() == 1
    assert pg.locator('#socle-cp-bandeau').count() == 0
    pg.check('#se-cp-actif')
    pg.locator('#se-cp-f button[type="submit"]').click()
    assert 'deux adresses' in pg.inner_text('#se-cp-f [data-err]')        # refus côté page, avant l'API
    pg.fill('#se-cp-e0', 'admin1@exemple.test')
    pg.fill('#se-cp-e1', 'admin2@exemple.test')
    pg.locator('#se-cp-f button[type="submit"]').click()
    pg.wait_for_selector('.dlg #cp-compris')
    assert pg.locator('.dlg [data-r="oui"]').is_disabled()
    pg.check('.dlg #cp-compris')
    pg.locator('.dlg [data-r="oui"]').click()
    pg.wait_for_selector('.dlg #ra-v')
    pg.fill('.dlg #ra-v', 'motdepasse-fictif')
    pg.locator('.dlg button[type="submit"]').click()
    pg.wait_for_selector('.cp-surv .resultat.ok', timeout=15000)
    assert pg.is_checked('#se-cp-actif')
    assert not erreurs, erreurs


def test_attente_bandeau_et_reglages_figes(page):
    pg, base, erreurs = page
    _ouvrir(pg, base, 'lang=en&coupure=attente')
    pg.wait_for_selector('#socle-cp-bandeau')
    assert 'CVE-2099-0001' in pg.inner_text('#socle-cp-bandeau')
    assert pg.locator('.cp-attente .cp-decl li').count() == 2
    assert pg.locator('#se-cp-f button[type="submit"]').is_disabled() and pg.locator('.cp-fige').count() == 1
    _ouvrir(pg, base, 'lang=fr&coupure=attente&role=operator')
    pg.wait_for_selector('#socle-cp-bandeau')
    assert 'CVE' not in pg.inner_text('#socle-cp-bandeau') and pg.locator('.cp-decl').count() == 0
    assert '***@' in pg.input_value('#se-cp-e0') and pg.locator('#se-cp-actif').is_disabled()
    _ouvrir(pg, base, 'lang=fr&coupure=coupee', '#/access')
    pg.wait_for_selector('#socle-cp-bandeau')
    assert 'CVE' not in pg.inner_text('#socle-cp-bandeau')
    assert not erreurs, erreurs


def test_hors_ligne_visible(page):
    pg, base, erreurs = page
    _ouvrir(pg, base, 'lang=fr&coupure=hors_ligne')
    assert pg.locator('.cp-alerte.cp-hors-ligne[role="alert"]').count() == 1
    assert 'injoignable' in pg.inner_text('.cp-alerte.cp-hors-ligne')
    assert not erreurs, erreurs


def test_identifiants_echappes(page):
    pg, base, erreurs = page
    _ouvrir(pg, base, 'lang=fr&coupure=attente')
    piege = '<img src=x onerror="window.PIEGE=1">'
    pg.evaluate("""p => { const d = _cp.etat.declencheurs[0]; d.id = p; d.module = p; d.version = p; d.lien = 'javascript:window.PIEGE=2';
      location.hash = '#/access'; location.hash = '#/security?onglet=coupure'; }""", piege)
    pg.wait_for_selector('#se-cp .cp-attente')
    assert pg.locator('#page img, #socle-cp-bandeau img').count() == 0 and pg.evaluate('window.PIEGE') is None
    assert pg.locator('#se-cp a[href^="javascript"]').count() == 0
    assert piege in pg.inner_text('.cp-decl')
    assert not erreurs, erreurs
