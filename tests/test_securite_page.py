# SPDX-License-Identifier: AGPL-3.0-or-later
"""Interface de la page Administration › Sécurité (CVE des paquets embarqués, durcissement) : textes FR / EN (mêmes
clés, libellé de chaque justification VEX du moteur, de chaque sévérité, statut et élément de durcissement), entrée de
menu et écran déclarés dans socle.js ; au navigateur (exemple web/charte/acces-exemple.html, API simulée, sans réseau) :
liste triée par sévérité avec non concernés en dernier, accord pour l'accès réseau désactivé par défaut, filtre gardé
dans l'adresse, liens des fiches en nouvel onglet, titres venus des bases échappés."""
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
from ksocle.admin.securite import DURCISSEMENT, ETATS_DURCISSEMENT
from ksocle.cve import JUSTIFICATIONS, SEVERITES, STATUTS

WEB = Path(ksocle.chemin_web())
SOCLE = WEB / 'socle'
NODE = shutil.which('node')
RANG = {'critique': 4, 'haute': 3, 'moyenne': 2, 'basse': 1, 'inconnue': 0}


def _textes():
    js = ("global.document = { documentElement: { dataset: {} } }; global.I18N = { fr: {}, en: {} };"
          f"eval(require('fs').readFileSync({json.dumps(str(SOCLE / 'i18n.js'))}, 'utf8'));"
          "console.log(JSON.stringify(I18N));")
    r = subprocess.run([NODE, '-e', js], capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout)


# ---------------------------------------------------------------------- textes
@pytest.mark.skipif(not NODE, reason='node absent')
def test_textes_securite_fr_en():
    i = _textes()
    fr, en = i['fr'], i['en']
    cles_fr = {k for k in fr if k.startswith('sec.')} | {'adm.securite'}
    cles_en = {k for k in en if k.startswith('sec.')} | {'adm.securite'}
    assert cles_fr == cles_en and len(cles_fr) > 150
    assert set(fr) == set(en)
    for j in JUSTIFICATIONS:
        assert fr.get('sec.j_' + j) and en.get('sec.j_' + j), j
    for s in SEVERITES:
        assert fr.get('sec.s_' + s) and en.get('sec.s_' + s), s
    for s in STATUTS:
        assert fr.get('sec.st_' + s) and en.get('sec.st_' + s), s
    for d in DURCISSEMENT:
        assert fr.get('sec.d_' + d) and en.get('sec.d_' + d), d
    for e in ETATS_DURCISSEMENT:
        assert fr.get('sec.de_' + e) and en.get('sec.de_' + e), e
    assert fr['sec.s_inconnue'] == 'Non évaluée' and en['sec.s_inconnue'] == 'Not rated'
    assert 'OSV.dev' in fr['sec.acces_envoi'] and 'rien d\'autre' in fr['sec.acces_envoi']
    assert 'nothing else' in en['sec.acces_envoi']


@pytest.mark.skipif(not NODE, reason='node absent')
def test_toutes_les_cles_utilisees_existent():
    """Clés écrites en clair dans l'écran Sécurité (les clés composées sont vérifiées par le test précédent)."""
    js = (SOCLE / 'socle.js').read_text(encoding='utf-8')
    debut = js.index('const SEC_SEVERITES')
    fin = js.index('/* ================================================================== Configuration')
    utilisees = set(re.findall(r"'(sec\.[a-z0-9_]+)'", js[debut:fin])) - {k for k in re.findall(r"'(sec\.[a-z0-9_]+)'\s*\+", js[debut:fin])}
    fr = _textes()['fr']
    assert utilisees and not sorted(k for k in utilisees if k not in fr)
    js_j = re.search(r"const SEC_JUSTIFICATIONS = \[(.*?)\];", js, re.S).group(1)
    assert set(re.findall(r"'([a-z_]+)'", js_j)) == set(JUSTIFICATIONS)


def test_menu_et_ecran_declares():
    js = (SOCLE / 'socle.js').read_text(encoding='utf-8')
    menu = js[js.index('const SOCLE_MENU = ['):js.index('];', js.index('const SOCLE_MENU = ['))]
    assert "{ route: 'security', cle: 'adm.securite', ico: 'm_securite', role: 'operator' }" in menu
    assert menu.index("route: 'updates'") < menu.index("route: 'security'")
    assert "security: { fn: (a, c) => ecranSecurite(a, c), titre: 'adm.securite', role: 'operator' }" in js
    assert re.search(r"m_securite: '<svg", js)
    ico = re.search(r"m_securite: '([^']+)'", js).group(1)
    assert ico != re.search(r"m_acces: '([^']+)'", js).group(1)
    code = re.sub(r'/\*.*?\*/', '', js, flags=re.S)
    assert not re.search(r'\b(?:NSX|vCenter|Clarity)\b', code)
    for route in ("'/api/v1/security'", "'/api/v1/security/settings'", "'/api/v1/security/check'",
                  "'/api/v1/security/import'", '`/api/v1/security/import/${q}`'):
        assert route in js, route


# ---------------------------------------------------------------------- au navigateur (exemple de la charte)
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
        pg = nav.new_page()
        erreurs = []
        pg.on('pageerror', lambda e: erreurs.append(str(e)))
        yield pg, f'http://127.0.0.1:{srv.server_port}/charte/acces-exemple.html', erreurs
        nav.close()
    srv.shutdown()


def _ordre(pg):
    lignes = pg.evaluate("""() => Array.from(document.querySelectorAll('#se-liste tbody tr')).map(tr => [
        (tr.querySelector('.sev').className.match(/sev-(\\w+)/) || [])[1], !!tr.querySelector('.sec-st-neutre')])""")
    cles = [(nc, -RANG[s]) for s, nc in lignes]
    return lignes, cles == sorted(cles)


def test_tri_par_severite_et_consentement_desactive(page):
    pg, base, erreurs = page
    pg.goto('about:blank')
    pg.goto(f'{base}?lang=fr#/security')
    pg.wait_for_selector('#se-liste tbody tr')
    assert pg.locator('#se-liste tbody tr').count() == 100
    pg.locator('[data-tout]').click()
    lignes, trie = _ordre(pg)
    assert trie and len(lignes) == 240 and lignes[0][0] == 'critique' and lignes[-1][1]
    lien = pg.locator('#se-liste a.sec-id').first
    assert lien.get_attribute('target') == '_blank' and lien.get_attribute('rel') == 'noopener noreferrer'
    pg.locator('#se-t-reglages').click()
    assert 'onglet=reglages' in pg.evaluate('location.hash')
    assert not pg.is_checked('#se-f-acces [data-c="actif"]')
    assert pg.locator('.sec-envoi b').count() == 1
    assert not erreurs, erreurs


def test_filtre_dans_adresse_et_verification(page):
    pg, base, erreurs = page
    pg.goto('about:blank')
    pg.goto(f'{base}?lang=en#/security?onglet=vulnerabilites&sev=haute&statut=a_traiter')
    pg.wait_for_selector('#se-liste tbody tr')
    assert pg.locator('#se-liste tbody tr').count() == 3
    assert pg.get_attribute('.sec-compteur[data-sev="haute"]', 'aria-pressed') == 'true'
    pg.locator('#se-verif').click()
    pg.wait_for_selector('#se-resume .sec-attente')
    assert pg.locator('#se-verif').is_disabled()
    pg.wait_for_selector('#se-resume .sec-attente', state='detached', timeout=15000)
    assert pg.locator('#se-verif').is_enabled()
    assert not erreurs, erreurs


@pytest.mark.skipif(not NODE, reason='node absent')
def test_textes_ligne_socle():
    from ksocle.admin.securite import ETATS_SOCLE
    i = _textes()
    for e in ETATS_SOCLE:
        assert i['fr'].get('sec.so_' + e) and i['en'].get('sec.so_' + e), e
    assert i['fr']['sec.so_en_retard_n'] == 'En retard de {n} version(s)' and '{n}' in i['en']['sec.so_en_retard_n']
    js = (SOCLE / 'socle.js').read_text(encoding='utf-8')
    assert "ligneSocle(d.socle)" in js and "if (!so || typeof so.version !== 'string') return '';" in js


def test_ligne_socle(page):
    """Ligne « Socle » de l'onglet Durcissement : en retard de N versions, à jour, inconnu, absente ; FR et EN."""
    pg, base, erreurs = page

    def ouvrir(langue, socle):
        pg.goto('about:blank')
        pg.goto(f'{base}?lang={langue}#/security?onglet=durcissement')
        pg.wait_for_selector('.sec-durc')
        pg.evaluate("""s => { if (s === 0) delete _sec.socle; else _sec.socle = s;
                             location.hash = '#/access'; location.hash = '#/security?onglet=durcissement'; }""", socle)
        pg.wait_for_selector('.sec-durc')
        pg.wait_for_timeout(100)

    pg.goto('about:blank')
    pg.goto(f'{base}?lang=fr#/security?onglet=durcissement')
    pg.wait_for_selector('#se-socle')
    txt = pg.locator('#se-socle').inner_text()
    assert 'Socle du système' in txt and '0.0.1' in txt and '0.0.3' in txt and 'En retard de 2 version(s)' in txt
    assert pg.locator('#se-socle .sec-de-attention').count() == 1
    assert pg.locator('.sec-durc > li').first.get_attribute('id') == 'se-socle'
    assert pg.locator('[data-etat="durcissement"] .point.pause').count() == 1

    piege = '<img src=x onerror="window.PIEGE=3">'
    ouvrir('en', {'version': '0.0.2', 'publiee': '0.0.2', 'verifie': 1798400000, 'etat': 'a_jour', 'retard': None})
    txt = pg.locator('#se-socle').inner_text()
    assert 'System base' in txt and 'Up to date' in txt and 'Installed version: 0.0.2' in txt
    assert pg.locator('#se-socle .sec-de-ok').count() == 1
    ouvrir('fr', {'version': '0.0.2', 'publiee': '0.0.2', 'verifie': 1798400000, 'datee': 1780000000, 'etat': 'ancienne',
                  'retard': None})
    txt = pg.locator('#se-socle').inner_text()
    assert 'À vérifier' in txt and 'À jour' not in txt and 'peut-être figée' in txt and '{d}' not in txt
    assert pg.locator('#se-socle .sec-de-attention').count() == 1
    assert pg.locator('[data-etat="durcissement"] .point.pause').count() == 1
    ouvrir('en', {'version': '0.0.1', 'publiee': '0.0.2', 'verifie': None, 'etat': 'en_retard', 'retard': None})
    txt = pg.locator('#se-socle').inner_text()
    assert 'Behind' in txt and 'version(s) behind' not in txt and 'never checked' in txt
    ouvrir('fr', {'version': piege, 'publiee': None, 'verifie': None, 'etat': 'inconnu', 'retard': None})
    txt = pg.locator('#se-socle').inner_text()
    assert 'Inconnu' in txt and 'inconnue' in txt and piege in txt
    assert pg.locator('#page img').count() == 0 and pg.evaluate('window.PIEGE') is None
    assert pg.locator('#se-socle .sec-de-non_fourni').count() == 1
    ouvrir('fr', 0)                                         # image Docker : pas de socle, pas de ligne
    assert pg.locator('#se-socle').count() == 0 and pg.locator('.sec-durc > li').count() >= 5
    ouvrir('fr', None)
    assert pg.locator('#se-socle').count() == 0
    assert not erreurs, erreurs


def test_titres_echappes(page):
    pg, base, erreurs = page
    pg.goto('about:blank')
    pg.goto(f'{base}?lang=fr#/security')
    pg.wait_for_selector('#se-liste tbody tr')
    piege = '<img src=x onerror="window.PIEGE=1">'
    pg.evaluate("""p => {
      const r = _sec.resultat; const c = r.constats[0];
      c.titre = p; c.paquet = p; c.vex = { etat: 'affected', justification: '', detail: p };
      c.lien = 'javascript:window.PIEGE=2'; _sec.durcissement.push({ id: 'x', etat: 'ok', source: 'appli', titre_fr: p, detail_fr: p });
      location.hash = '#/access'; location.hash = '#/security';
    }""", piege)
    pg.wait_for_selector('#se-liste tbody tr')
    assert pg.locator('#page img').count() == 0 and pg.evaluate('window.PIEGE') is None
    assert pg.locator('#se-liste a[href^="javascript"]').count() == 0
    assert piege in pg.locator('#se-liste tbody tr').first.inner_text()
    assert not erreurs, erreurs


@pytest.mark.parametrize('langue, dit, interdit', [('fr', 'n\'est pas vérifiée', 'Aucune CVE connue'),
                                                   ('en', 'is not verified', 'No known CVE')])
def test_sans_base_jamais_de_vert_ni_de_zero(page, langue, dit, interdit):
    pg, base, erreurs = page
    pg.goto('about:blank')
    pg.goto(f'{base}?lang={langue}&securite=sans_base#/security')
    pg.wait_for_selector('#se-liste .sec-aucune')
    z = pg.locator('#se-liste .sec-aucune')
    assert 'attention' in z.get_attribute('class') and ' ok' not in z.get_attribute('class')
    assert dit in z.inner_text() and interdit not in z.inner_text()
    assert set(pg.locator('.sec-compteur .n').all_inner_texts()) == {'—'}
    assert '(—)' in pg.locator('#se-g-sev').inner_text()
    assert pg.locator('[data-etat="vulnerabilites"]').first.inner_text().strip() == '—'
    assert not erreurs, erreurs
