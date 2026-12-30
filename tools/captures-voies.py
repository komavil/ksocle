#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Captures de la mise en service d'une mise à jour (page web/charte/voies-exemple.html, vrais écrans de socle/voies.js, API
simulée, données fictives, aucun accès réseau) : clair et sombre, français et anglais, 1280 px et téléphone (390 px).

Les images sont produites dans un dossier temporaire propre à ce lancement, puis copiées une à une à la fin : une image du
même nom est remplacée, aucune autre n'est touchée, et un lancement en échec ne copie rien.

    python3 tools/captures-voies.py [dossier]     (défaut ~/captures/ksocle/maj-sans-redemarrage ; Playwright + Chromium)
"""
import functools
import http.server
import re
import shutil
import sys
import tempfile
import threading
from pathlib import Path

from playwright.sync_api import sync_playwright

WEB = Path(__file__).resolve().parents[1] / 'ksocle' / 'web'
CLE_BRUTE = re.compile(r'\b(?:mv|adm|commun|refus|ex)\.[a-z][a-z0-9_]+\b')


class Muet(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *a):
        pass


def controler(pg, ou):
    brutes = sorted(set(CLE_BRUTE.findall(pg.evaluate('document.body.innerText'))))
    assert not brutes, f'{ou} : clés non traduites {brutes}'
    r = pg.evaluate("""() => { const w = innerWidth + 1;
        return { trop: [...document.querySelectorAll('#page *, .dlg *')].filter(e => e.offsetParent && !e.closest('.tbl-wrap') && !e.classList.contains('sr-only') && e.getBoundingClientRect().right > w).slice(0, 4).map(e => e.tagName + '.' + e.className),
                 petit: [...document.querySelectorAll('.mv *, .dlg *')].filter(e => e.offsetParent && [...e.childNodes].some(n => n.nodeType === 3 && n.textContent.trim()) && parseFloat(getComputedStyle(e).fontSize) < 12).slice(0, 4).map(e => e.className) }; }""")
    assert not r['trop'] and not r['petit'], f'{ou} : {r}'


def main() -> int:
    sortie = Path(sys.argv[1] if len(sys.argv) > 1 else Path.home() / 'captures' / 'ksocle' / 'maj-sans-redemarrage')
    srv = http.server.ThreadingHTTPServer(('127.0.0.1', 0), functools.partial(Muet, directory=str(WEB)))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f'http://127.0.0.1:{srv.server_port}/charte/voies-exemple.html'
    with tempfile.TemporaryDirectory(prefix='ksocle-voies-') as tmp, sync_playwright() as p:
        nav = p.chromium.launch()
        for theme, schema in (('clair', 'light'), ('sombre', 'dark')):
            for lg in ('fr', 'en'):
                for ecran, largeur, haut in (('', 1280, 800), ('-telephone', 390, 844)):
                    ctx = nav.new_context(viewport={'width': largeur, 'height': haut}, color_scheme=schema, locale=lg, reduced_motion='reduce')
                    pg = ctx.new_page()
                    erreurs = []
                    pg.on('pageerror', lambda e: erreurs.append(str(e)))
                    suf = f'{ecran}-{theme}-{lg}'

                    def ouvrir(cas, plus=''):
                        pg.goto('about:blank')
                        pg.goto(f'{base}?lang={lg}&cas={cas}{plus}#/immuable')
                        pg.wait_for_selector('[data-mv="redem"]')

                    def capture(nom):
                        controler(pg, nom + suf)
                        pg.screenshot(path=f'{tmp}/{nom}{suf}.png')

                    ouvrir('attente')
                    capture('01-en-attente')
                    pg.click('[data-mv="voir"]')
                    pg.wait_for_selector('.dlg #mv-m')
                    capture('02-voie-services')
                    ouvrir('premiere')
                    pg.click('[data-mv="voir"]')
                    pg.wait_for_selector('.dlg #mv-m')
                    pg.click('.dlg details:has(.mv-ecartees) summary')
                    capture('03-voies-ecartees')
                    pg.click('.dlg details:has(#mv-v) summary')
                    pg.select_option('#mv-v', 'kexec')
                    pg.click('[data-r="autre"]')
                    pg.wait_for_selector('#mv-neuf')
                    capture('04-premiere-relance-directe')
                    ouvrir('occupe')
                    capture('05-travail-en-cours')
                    pg.click('[data-mv="voir"]')
                    pg.wait_for_selector('.dlg [data-r="encore"]')
                    capture('06-il-faut-attendre')
                    ouvrir('occupe')
                    pg.click('[data-mv="redem"]')
                    pg.wait_for_selector('#mv-f')
                    capture('07-redemarrage-complet')
                    ouvrir('bloque')
                    capture('08-alerte-mise-a-jour-retenue')
                    ouvrir('cours', '&pas=1500&fige=1')
                    pg.wait_for_function("document.querySelectorAll('.mv-etapes li').length === 3 && (document.querySelector('.mv-temps') || {}).textContent", timeout=20000)
                    capture('09-progression-interruption')
                    for i, cas in enumerate(('reussie', 'repli', 'retour', 'annulee')):
                        ouvrir(cas)
                        capture(f'{10 + i}-resultat-{cas}')
                    ouvrir('rien')
                    capture('14-a-confirmer-au-demarrage')
                    ouvrir('attente')
                    pg.click('details[data-id="reglages"] summary')
                    pg.click('details[data-id="historique"] summary')
                    pg.locator('details[data-id="reglages"]').scroll_into_view_if_needed()
                    capture('15-voies-permises-historique')
                    assert not erreurs, erreurs
                    ctx.close()
        nav.close()
        images = sorted(Path(tmp).glob('*.png'))
        sortie.mkdir(parents=True, exist_ok=True)
        for f in images:
            shutil.copyfile(f, sortie / f.name)
    srv.shutdown()
    print(f'{len(images)} captures : {sortie}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
