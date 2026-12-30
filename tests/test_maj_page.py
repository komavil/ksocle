# SPDX-License-Identifier: AGPL-3.0-or-later
"""Page Administration › Mises à jour selon le mode d'installation, au navigateur (exemple web/charte/acces-exemple.html,
API simulée, sans réseau) : Docker avec le service ksocle-maj (bouton, confirmation, suivi, rechargement), Docker avec
retour arrière, Docker sans le service (commande + activation), appliance, Kubernetes ; textes FR / EN."""
import functools
import http.server
import re
import threading
from pathlib import Path

import pytest

import ksocle

WEB = Path(ksocle.chemin_web())


def test_cles_utilisees_existent_fr_en():
    js = (WEB / 'socle' / 'socle.js').read_text(encoding='utf-8')
    debut = js.index('/* ================================================================== Mises à jour')
    fin = js.index('/* ================================================================== Sécurité')
    utilisees = set(re.findall(r"'(maj\.[a-z0-9_]+)'", js[debut:fin]))
    i18n = (WEB / 'socle' / 'i18n.js').read_text(encoding='utf-8')
    assert utilisees and [k for k in sorted(utilisees) if i18n.count(f'"{k}"') != 2] == []
    for e in ('en_cours', 'reussi', 'echec', 'retour_arriere', 'retour_arriere_echoue'):
        assert i18n.count(f'"maj.svc_{e}"') == 2, e                  # états du service (ksocle-maj Etat.etat)
    assert "'/api/v1/updates/apply'" in js and "'/api/v1/updates/service'" in js


def test_motifs_du_serveur_traduits():
    """Un motif de `verifier` écrit en français dans le code Python a sa traduction dans la page."""
    js = (WEB / 'socle' / 'socle.js').read_text(encoding='utf-8')
    i18n = (WEB / 'socle' / 'i18n.js').read_text(encoding='utf-8')
    table = dict(re.findall(r"^  '([^']+)': '(maj\.err_\w+)',$", js, re.M))
    src = Path(ksocle.__file__).parent / 'admin'
    lecture = re.findall(r'raise ReponseRefusee\(f?"([^"({]+)', (src / 'lecture.py').read_text(encoding='utf-8'))
    corps = (src / 'maj.py').read_text(encoding='utf-8').split('ANNONCE_MAX')[0].split('RELEASE_MAX', 1)[1]
    motifs = {m.strip() for m in lecture + re.findall(r'raise ValueError\("([^"]+)"', corps)}
    assert len(motifs) >= 6 and motifs <= set(table)
    for fr, cle in table.items():
        assert f'"{cle}": "{fr}"' in i18n and i18n.count(f'"{cle}"') == 2, cle
    assert js.count('texteErreurMaj(') == 3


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
        ctx = nav.new_context()
        pg = ctx.new_page()
        erreurs = []
        pg.on('pageerror', lambda e: erreurs.append(str(e)))
        yield pg, f'http://127.0.0.1:{srv.server_port}/charte/acces-exemple.html', erreurs
        nav.close()
    srv.shutdown()


def _ouvrir(pg, base, q):
    pg.goto('about:blank')
    pg.goto(f'{base}?{q}#/updates')
    pg.wait_for_selector('#mj-etat .specs')


def test_docker_avec_service_bouton_puis_rechargement(page):
    pg, base, erreurs = page
    _ouvrir(pg, base, 'lang=fr&maj=docker')
    assert 'Conteneur Docker' in pg.inner_text('#mj-etat')
    assert pg.is_visible('#mj-svc') and 'actif' in pg.inner_text('#mj-svc')
    assert pg.locator('#mj-etat [data-copier-cmd]').count() == 0          # bouton à la place de la commande
    pg.click('#mj-appliquer')
    pg.wait_for_selector('.dlg [data-r="oui"]')
    assert 'v1.5.0' in pg.inner_text('.dlg')
    with pg.expect_navigation(timeout=20000):
        pg.click('.dlg [data-r="oui"]')
    pg.wait_for_selector('#mj-etat .specs')
    assert '1.5.0' in pg.inner_text('#mj-etat .specs') and pg.locator('#mj-appliquer').count() == 0
    assert 'réussie' in pg.inner_text('#mj-svc')
    assert not erreurs, erreurs


def test_docker_retour_arriere_affiche(page):
    pg, base, erreurs = page
    _ouvrir(pg, base, 'lang=en&maj=echec')
    pg.click('#mj-appliquer')
    pg.click('.dlg [data-r="oui"]')
    pg.wait_for_selector('#mj-svc .resultat.ko', timeout=20000)
    txt = pg.inner_text('#mj-svc')
    assert 'previous version put back into service' in txt and 'unhealthy' in txt
    assert not erreurs, erreurs


def test_docker_sans_service(page):
    pg, base, erreurs = page
    _ouvrir(pg, base, 'lang=fr&maj=sans')
    assert pg.locator('#mj-appliquer').count() == 0
    assert 'docker compose pull && docker compose up -d' in pg.inner_text('#mj-etat')
    svc = pg.inner_text('#mj-svc')
    assert 'inactif' in svc and 'docker compose --profile maj up -d' in svc
    assert not erreurs, erreurs


def test_appliance_et_kubernetes(page):
    pg, base, erreurs = page
    _ouvrir(pg, base, 'lang=fr&maj=appliance')
    assert 'Système immuable' in pg.inner_text('#mj-etat') and not pg.is_visible('#mj-svc')
    assert pg.locator('#mj-appliquer').count() == 0
    _ouvrir(pg, base, 'lang=en&maj=kubernetes')
    assert 'helm upgrade' in pg.inner_text('#mj-etat') and not pg.is_visible('#mj-svc')
    assert not erreurs, erreurs
