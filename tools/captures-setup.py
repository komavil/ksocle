#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Captures du bouton « Setup » et de l'assistant de configuration (page web/charte/setup-exemple.html, progression
simulée) : clair et sombre (thème détecté du système), français et anglais, mouvement réduit. Contrôle aussi au
navigateur : bouton atteint au clavier, aria-label, halo animé ou coupé, bouton caché une fois l'assistant fini.

    python3 tools/captures-setup.py [dossier]     (défaut ~/captures/ksocle-setup ; Playwright + Chromium requis)
"""
import sys
from pathlib import Path

from playwright.sync_api import sync_playwright

ICI = Path(__file__).resolve().parents[1]
PAGE = (ICI / 'ksocle' / 'web' / 'charte' / 'setup-exemple.html').as_uri()


def main() -> int:
    sortie = Path(sys.argv[1] if len(sys.argv) > 1 else Path.home() / 'captures' / 'ksocle-setup')
    sortie.mkdir(parents=True, exist_ok=True)
    with sync_playwright() as p:
        nav = p.chromium.launch()
        for theme, schema in (('clair', 'light'), ('sombre', 'dark')):
            for lg in ('fr', 'en'):
                ctx = nav.new_context(viewport={'width': 1280, 'height': 760}, color_scheme=schema, locale=lg)
                pg = ctx.new_page()
                pg.goto(f'{PAGE}?lang={lg}&faits=3')
                b = pg.locator('.tb-setup')
                assert b.is_visible() and b.locator('.tb-setup-pastille').inner_text() == '3/7'
                assert (b.get_attribute('aria-label') or '').startswith('Assistant' if lg == 'fr' else 'Setup wizard')
                assert pg.evaluate("getComputedStyle(document.querySelector('.tb-setup')).animationName") == 'ks-setup-halo'
                pg.keyboard.press('Tab')
                pg.keyboard.press('Tab')
                assert pg.evaluate("document.activeElement.classList.contains('tb-setup')"), 'bouton hors clavier'
                pg.screenshot(path=str(sortie / f'bouton-{theme}-{lg}.png'), clip={'x': 760, 'y': 0, 'width': 520, 'height': 60})
                pg.keyboard.press('Enter')
                pg.wait_for_selector('.ks-setup-wiz .wiz-main h3')
                pg.screenshot(path=str(sortie / f'assistant-{theme}-{lg}.png'))
                # fin : toutes les étapes faites → écran de fin, bouton caché, entrée de menu présente
                for _ in range(8):
                    if pg.locator('[data-act="terminee"]').count():
                        pg.locator('[data-act="terminee"]').click()
                    elif pg.locator('[data-act="suivante"]').count():
                        pg.locator('[data-act="suivante"]').click()
                    if pg.locator('[data-revoir]').count():
                        break
                assert pg.locator('[data-revoir]').is_visible() and not b.is_visible()
                assert pg.locator('.nav-item[data-route="setup"]').is_visible()
                pg.screenshot(path=str(sortie / f'fin-{theme}-{lg}.png'))
                ctx.close()
        ctx = nav.new_context(viewport={'width': 1280, 'height': 760}, color_scheme='dark', reduced_motion='reduce')
        pg = ctx.new_page()
        pg.goto(f'{PAGE}?lang=fr&faits=3')
        assert pg.evaluate("getComputedStyle(document.querySelector('.tb-setup')).animationName") == 'none'
        pg.screenshot(path=str(sortie / 'bouton-mouvement-reduit-sombre-fr.png'), clip={'x': 760, 'y': 0, 'width': 520, 'height': 60})
        ctx.close()
        nav.close()
    print(f'captures : {sortie}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
