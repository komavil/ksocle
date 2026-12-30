#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Captures du menu de gauche (groupe Infrastructure > Ports) et de la page Accès & sécurité à onglets (page
web/charte/acces-exemple.html, vrais écrans de socle/socle.js, données simulées) : clair et sombre (thème détecté du
système), français et anglais. Contrôle aussi au navigateur : Ports sous Infrastructure et plus sous Administration,
rôles ARIA tablist / tab / tabpanel, flèches et Début / Fin du clavier, onglet gardé dans l'adresse et rouvert au
rechargement, onglet inconnu ramené au premier, onglets limités aux fonctions proposées par l'appli.

    python3 tools/captures-acces.py [dossier]     (défaut ~/captures/ksocle-auth-onglets ; Playwright + Chromium requis)
"""
import sys
from pathlib import Path

from playwright.sync_api import sync_playwright

ICI = Path(__file__).resolve().parents[1]
PAGE = (ICI / 'ksocle' / 'web' / 'charte' / 'acces-exemple.html').as_uri()
TOUS = ['comptes', 'totp', 'oidc', 'ad', 'jetons', 'sessions']


def onglets(pg):
    return pg.eval_on_selector_all('[role="tab"]', 'l => l.map(b => b.dataset.onglet)')


def actif(pg):
    return pg.eval_on_selector('[role="tab"][aria-selected="true"]', 'b => b.dataset.onglet')


def controler_menu(pg, lg):
    groupes = pg.eval_on_selector_all('#nav-admin .nav-group-title', 'l => l.map(x => x.textContent)')
    assert groupes == ['Infrastructure', 'Administration'], groupes
    ordre = pg.eval_on_selector_all('#nav-admin > *', 'l => l.map(x => x.dataset.route || x.textContent)')
    i_infra, i_admin, i_ports = ordre.index('Infrastructure'), ordre.index('Administration'), ordre.index('ports')
    assert i_infra < i_ports < i_admin, ordre                       # Ports dans Infrastructure, pas dans Administration
    assert pg.locator('#nav-admin a[href="#/ports"]').count() == 1


def controler_aria(pg):
    liste = pg.locator('[role="tablist"]')
    assert liste.count() == 1 and liste.get_attribute('aria-label')
    for b in pg.locator('[role="tab"]').all():
        p = pg.locator('#' + b.get_attribute('aria-controls'))
        assert p.get_attribute('role') == 'tabpanel' and p.get_attribute('aria-labelledby') == b.get_attribute('id')
        sel = b.get_attribute('aria-selected') == 'true'
        assert b.get_attribute('tabindex') == ('0' if sel else '-1') and p.is_hidden() != sel


def main() -> int:
    sortie = Path(sys.argv[1] if len(sys.argv) > 1 else Path.home() / 'captures' / 'ksocle-auth-onglets')
    sortie.mkdir(parents=True, exist_ok=True)
    with sync_playwright() as p:
        nav = p.chromium.launch()
        for theme, schema in (('clair', 'light'), ('sombre', 'dark')):
            for lg in ('fr', 'en'):
                ctx = nav.new_context(viewport={'width': 1280, 'height': 860}, color_scheme=schema, locale=lg)
                pg = ctx.new_page()
                pg.goto(f'{PAGE}?lang={lg}#/access')
                pg.wait_for_selector('[role="tab"]')
                assert pg.evaluate('document.documentElement.dataset.theme') == theme       # thème du système
                controler_menu(pg, lg)
                assert onglets(pg) == TOUS and actif(pg) == 'comptes'
                controler_aria(pg)
                pg.screenshot(path=str(sortie / f'comptes-{theme}-{lg}.png'))
                pg.screenshot(path=str(sortie / f'menu-{theme}-{lg}.png'), clip={'x': 0, 'y': 0, 'width': 260, 'height': 640})
                # clavier : flèche droite = onglet suivant (activé, focus, adresse), Fin / Début, retour circulaire
                pg.locator('[role="tab"][aria-selected="true"]').focus()
                pg.keyboard.press('ArrowRight')
                assert actif(pg) == 'totp' and pg.evaluate('document.activeElement.dataset.onglet') == 'totp'
                assert pg.evaluate('location.hash') == '#/access?onglet=totp'
                controler_aria(pg)
                pg.screenshot(path=str(sortie / f'totp-{theme}-{lg}.png'))
                pg.keyboard.press('End')
                assert actif(pg) == 'sessions'
                pg.keyboard.press('ArrowRight')
                assert actif(pg) == 'comptes'
                pg.keyboard.press('ArrowLeft')
                assert actif(pg) == 'sessions'
                pg.screenshot(path=str(sortie / f'sessions-{theme}-{lg}.png'))
                pg.keyboard.press('Home')
                assert actif(pg) == 'comptes'
                # clic + rechargement : le même onglet se rouvre
                pg.locator('[role="tab"][data-onglet="oidc"]').click()
                assert pg.evaluate('location.hash') == '#/access?onglet=oidc'
                pg.reload()
                pg.wait_for_selector('[role="tab"]')
                assert actif(pg) == 'oidc'
                pg.screenshot(path=str(sortie / f'oidc-{theme}-{lg}.png'))
                pg.locator('[role="tab"][data-onglet="jetons"]').click()
                pg.wait_for_selector('#ac-jetons table')
                pg.screenshot(path=str(sortie / f'jetons-{theme}-{lg}.png'))
                ctx.close()
        # lien direct, onglet inconnu, fonctions limitées par l'appli (type « client » : pas de Keycloak ni d'AD)
        ctx = nav.new_context(viewport={'width': 1280, 'height': 860}, color_scheme='dark', locale='fr')
        pg = ctx.new_page()
        pg.goto(f'{PAGE}?lang=fr#/access?onglet=sessions')
        pg.wait_for_selector('[role="tab"]')
        assert actif(pg) == 'sessions'
        pg.goto(f'{PAGE}?lang=fr#/access?onglet=inconnu')
        pg.reload()
        pg.wait_for_selector('[role="tab"]')
        assert actif(pg) == 'comptes' and pg.evaluate('location.hash') == '#/access?onglet=comptes'
        pg.goto(f'{PAGE}?lang=fr&fonctions=comptes,totp#/access?onglet=oidc')
        pg.wait_for_selector('[role="tab"]')
        assert onglets(pg) == ['comptes', 'totp', 'sessions'] and actif(pg) == 'comptes', onglets(pg)
        pg.screenshot(path=str(sortie / 'fonctions-limitees-sombre-fr.png'))
        pg.goto(f'{PAGE}?lang=fr#/ports')
        pg.wait_for_selector('.nav-item.active[data-route="ports"]')
        pg.screenshot(path=str(sortie / 'ports-sombre-fr.png'))
        ctx.close()
        nav.close()
    print(f'captures : {sortie}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
