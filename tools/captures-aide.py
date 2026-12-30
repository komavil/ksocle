#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Captures du menu d'aide ouvert depuis le logo et le nom de l'appli (page web/charte/acces-exemple.html, vrais
écrans de socle/socle.js + socle/aide.js, données simulées) : ouvert au survol et au clavier, clair et sombre (thème
détecté du système), français et anglais, largeur 1024 px, vue tactile 390 px, adresses données par le serveur, et
sans socle.js (web/charte/setup-exemple.html, montage déclaratif). Contrôle aussi au navigateur : rôles ARIA,
entrées et ordre, liens en nouvel onglet (rel noopener noreferrer), Échap rend le focus au bouton, Tab ferme, sortie
de la souris (après le délai), clic dehors, toucher, texte ≥ 12 px, contraste AA des entrées, mouvement réduit.

    python3 tools/captures-aide.py [dossier]     (défaut ~/captures/menu-aide-kb ; Playwright + Chromium requis)
"""
import sys
from pathlib import Path

from playwright.sync_api import sync_playwright

ICI = Path(__file__).resolve().parents[1]
CHARTE = ICI / 'ksocle' / 'web' / 'charte'
PAGE = (CHARTE / 'acces-exemple.html').as_uri()
SANS_SOCLE = (CHARTE / 'setup-exemple.html').as_uri()
ENTREES = ['site', 'prerequis', 'documentation', 'kb']
LIBELLES = {'fr': ['Site web de exemple', 'Prérequis', 'Documentation', 'Base de connaissances'],
            'en': ['exemple website', 'Requirements', 'Documentation', 'Knowledge base']}
ZONE = {'x': 0, 'y': 0, 'width': 560, 'height': 260}

MESURES = """() => {
  const lum = c => { const [r, g, b] = c.match(/[\\d.]+/g).slice(0, 3).map(Number).map(v => { v /= 255; return v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4; });
                     return 0.2126 * r + 0.7152 * g + 0.0722 * b; };
  const ratio = (a, b) => { const [x, y] = [lum(a), lum(b)].sort((p, q) => q - p); return (x + 0.05) / (y + 0.05); };
  const menu = document.querySelector('.ks-aide-menu'), fond = getComputedStyle(menu).backgroundColor;
  const textes = Array.from(menu.querySelectorAll('.ks-aide-lib')).map(e => getComputedStyle(e));
  const r = menu.getBoundingClientRect();
  return { tailles: textes.map(s => parseFloat(s.fontSize)), contrastes: textes.map(s => ratio(s.color, fond)),
           ext: ratio(getComputedStyle(menu.querySelector('.ks-aide-ext')).color, fond),
           chevron: ratio(getComputedStyle(document.querySelector('.ks-aide-chevron')).color, 'rgb(0, 0, 0)'),
           dedans: r.left >= 0 && r.right <= innerWidth && r.bottom <= innerHeight, fond };
}"""


def ouvert(pg):
    return pg.get_attribute('.ks-aide-btn', 'aria-expanded') == 'true' and pg.locator('.ks-aide-menu').is_visible()


def controler(pg, lg, theme):
    b = pg.locator('.ks-aide-btn')
    assert b.get_attribute('aria-haspopup') == 'menu' and b.get_attribute('aria-controls') == pg.get_attribute('.ks-aide-menu', 'id')
    assert pg.get_attribute('.ks-aide-menu', 'role') == 'menu'
    ids = pg.eval_on_selector_all('.ks-aide-item', 'l => l.map(a => a.dataset.aide)')
    assert ids == ENTREES, ids
    libs = pg.eval_on_selector_all('.ks-aide-lib', 'l => l.map(a => a.textContent)')
    assert libs == LIBELLES[lg], libs
    for a in pg.locator('.ks-aide-item').all():
        assert a.get_attribute('role') == 'menuitem' and a.get_attribute('target') == '_blank'
        assert a.get_attribute('rel') == 'noopener noreferrer' and a.get_attribute('href').startswith('https://')
    m = pg.evaluate(MESURES)
    assert min(m['tailles']) >= 12, m
    assert min(m['contrastes']) >= 4.5 and m['ext'] >= 4.5 and m['chevron'] >= 4.5, m
    assert m['dedans'], m
    attendu = 'rgb(255, 255, 255)' if theme == 'clair' else 'rgb(33, 51, 59)'
    assert m['fond'] == attendu, m                                # le menu suit le thème, pas la barre noire


def main() -> int:
    sortie = Path(sys.argv[1] if len(sys.argv) > 1 else Path.home() / 'captures' / 'menu-aide-kb')
    sortie.mkdir(parents=True, exist_ok=True)
    with sync_playwright() as p:
        nav = p.chromium.launch()
        for theme, schema in (('clair', 'light'), ('sombre', 'dark')):
            for lg in ('fr', 'en'):
                ctx = nav.new_context(viewport={'width': 1280, 'height': 760}, color_scheme=schema, locale=lg)
                pg = ctx.new_page()
                pg.goto(f'{PAGE}?lang={lg}#/access')
                pg.wait_for_selector('.ks-aide-btn')
                assert pg.evaluate('document.documentElement.dataset.theme') == theme
                # fermé : logo et nom à la même place que l'ancien lien (marge gauche de la barre), chevron vers le bas
                assert pg.evaluate("document.querySelector('.ks-aide-btn .logo').getBoundingClientRect().left") == 20
                if lg == 'fr':
                    pg.screenshot(path=str(sortie / f'ksocle-menu-aide-ferme-{theme}-fr.png'), clip={'x': 0, 'y': 0, 'width': 560, 'height': 60})
                # survol : ouvre après le délai d'intention, se referme en quittant (après le délai anti-tremblement)
                pg.hover('.ks-aide-btn')
                pg.wait_for_selector('.ks-aide-menu:not([hidden])')
                controler(pg, lg, theme)
                pg.hover('.ks-aide-item[data-aide="documentation"]')
                pg.screenshot(path=str(sortie / f'ksocle-menu-aide-{theme}-{lg}.png'), clip=ZONE)
                pg.mouse.move(900, 500)
                pg.wait_for_timeout(120)
                assert ouvert(pg), 'refermé sans délai'
                pg.wait_for_selector('.ks-aide-menu', state='hidden')
                # clavier : Tab jusqu'au bouton, flèche bas = première entrée, Fin, Échap = focus rendu
                pg.mouse.move(900, 500)
                pg.evaluate('document.activeElement && document.activeElement.blur()')
                pg.keyboard.press('Tab')
                assert pg.evaluate("document.activeElement.classList.contains('ks-aide-btn')"), 'bouton hors clavier'
                pg.keyboard.press('ArrowDown')
                assert ouvert(pg) and pg.evaluate('document.activeElement.dataset.aide') == 'site'
                pg.keyboard.press('ArrowDown')
                assert pg.evaluate('document.activeElement.dataset.aide') == 'prerequis'
                pg.screenshot(path=str(sortie / f'ksocle-menu-aide-clavier-{theme}-{lg}.png'), clip=ZONE)
                pg.keyboard.press('End')
                assert pg.evaluate('document.activeElement.dataset.aide') == 'kb'
                pg.keyboard.press('ArrowDown')
                assert pg.evaluate('document.activeElement.dataset.aide') == 'site'
                pg.keyboard.press('Escape')
                assert not ouvert(pg) and pg.evaluate("document.activeElement.classList.contains('ks-aide-btn')")
                pg.keyboard.press('Enter')
                assert ouvert(pg) and pg.evaluate('document.activeElement.dataset.aide') == 'site'
                pg.keyboard.press('Tab')
                pg.wait_for_selector('.ks-aide-menu', state='hidden')
                # clic : ouvre, clic dehors : ferme
                pg.mouse.move(900, 500)
                pg.wait_for_timeout(50)
                pg.click('.ks-aide-btn')
                assert ouvert(pg)
                pg.mouse.click(900, 500)
                assert not ouvert(pg)
                ctx.close()
        # largeur 1024 px
        ctx = nav.new_context(viewport={'width': 1024, 'height': 700}, color_scheme='dark', locale='fr')
        pg = ctx.new_page()
        pg.goto(f'{PAGE}?lang=fr#/access')
        pg.wait_for_selector('.ks-aide-btn')
        pg.hover('.ks-aide-btn')
        pg.wait_for_selector('.ks-aide-menu:not([hidden])')
        controler(pg, 'fr', 'sombre')
        pg.screenshot(path=str(sortie / 'ksocle-menu-aide-1024-sombre-fr.png'))
        ctx.close()
        # tactile 390 px : un toucher ouvre, un autre referme, toucher dehors ferme
        for theme, schema in (('clair', 'light'), ('sombre', 'dark')):
            ctx = nav.new_context(viewport={'width': 390, 'height': 844}, device_scale_factor=2, is_mobile=True,
                                  has_touch=True, color_scheme=schema, locale='fr')
            pg = ctx.new_page()
            pg.goto(f'{PAGE}?lang=fr#/access')
            pg.wait_for_selector('.ks-aide-btn')
            pg.tap('.ks-aide-btn')
            assert ouvert(pg)
            controler(pg, 'fr', theme)
            pg.screenshot(path=str(sortie / f'ksocle-menu-aide-tactile-390-{theme}-fr.png'))
            pg.tap('.ks-aide-btn')
            assert not ouvert(pg)
            pg.tap('.ks-aide-btn')
            pg.tap('#page')
            assert not ouvert(pg)
            ctx.close()
        # adresses données par le serveur (base propre, base de connaissances masquée) ; mouvement réduit
        ctx = nav.new_context(viewport={'width': 1280, 'height': 760}, color_scheme='dark', locale='en', reduced_motion='reduce')
        pg = ctx.new_page()
        pg.goto(f'{PAGE}?lang=en&aide=serveur#/access')
        pg.wait_for_selector('.ks-aide-btn')
        pg.click('.ks-aide-btn')
        assert pg.eval_on_selector_all('.ks-aide-item', 'l => l.map(a => a.dataset.aide)') == ['site', 'prerequis', 'documentation']
        assert pg.get_attribute('.ks-aide-item[data-aide="site"]', 'href') == 'https://docs.exemple.org/en/exemple/'
        assert pg.evaluate("getComputedStyle(document.querySelector('.ks-aide-menu')).animationName") == 'none'
        pg.screenshot(path=str(sortie / 'ksocle-menu-aide-serveur-sombre-en.png'), clip=ZONE)
        ctx.close()
        # sans socle.js : montage déclaratif (data-ks-aide), clair, anglais
        ctx = nav.new_context(viewport={'width': 1280, 'height': 760}, color_scheme='light', locale='en')
        pg = ctx.new_page()
        pg.goto(f'{SANS_SOCLE}?lang=en&faits=3')
        pg.wait_for_selector('.ks-aide-btn')
        pg.hover('.ks-aide-btn')
        pg.wait_for_selector('.ks-aide-menu:not([hidden])')
        controler(pg, 'en', 'clair')
        pg.screenshot(path=str(sortie / 'ksocle-menu-aide-sans-socle-clair-en.png'), clip=ZONE)
        ctx.close()
        nav.close()
    print(f'captures : {sortie}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
