#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Captures de la page Administration › Sécurité (page web/charte/acces-exemple.html servie en local, vrais écrans de
socle/socle.js, API simulée, aucun accès réseau) : chaque onglet (Vulnérabilités, Durcissement, Réglages, Hors ligne),
un filtre appliqué, la vérification en cours, l'état « jamais vérifié », l'accord donné, la confirmation « Oublier » ;
clair et sombre, français et anglais, à 1280 px, et la liste à 1024 px.

Contrôles au navigateur : aucune clé de texte non traduite visible, aucune erreur JavaScript, accord pour l'accès
réseau désactivé par défaut, liste triée par sévérité (non concernés en dernier), filtre et onglet gardés dans
l'adresse, liens des fiches en nouvel onglet (noopener noreferrer), « Vérifier maintenant » qui passe en cours puis
revient.

    python3 tools/captures-securite.py [dossier]     (défaut ~/captures/ksocle-securite ; Playwright + Chromium requis)
"""
import functools
import http.server
import re
import sys
import threading
from pathlib import Path

from playwright.sync_api import sync_playwright

WEB = Path(__file__).resolve().parents[1] / 'ksocle' / 'web'
CLE_BRUTE = re.compile(r'\b(?:sec|adm|commun|maj|refus|ex)\.[a-z][a-z0-9_]+\b')
RANG = {'critique': 4, 'haute': 3, 'moyenne': 2, 'basse': 1, 'inconnue': 0}


class Silencieux(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *a):
        pass


def serveur():
    srv = http.server.ThreadingHTTPServer(('127.0.0.1', 0), functools.partial(Silencieux, directory=str(WEB)))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f'http://127.0.0.1:{srv.server_port}/charte/acces-exemple.html'


def sans_cle_brute(pg, ou):
    texte = pg.evaluate("""() => document.body.innerText + ' ' + Array.from(document.querySelectorAll('[title],[aria-label]'))
        .filter(e => e.offsetParent !== null).map(e => [e.title, e.getAttribute('aria-label')].join(' ')).join(' ')""")
    brutes = sorted(set(CLE_BRUTE.findall(texte)))
    assert not brutes, f'{ou} : clés non traduites {brutes}'


def sans_debordement(pg, ou):
    """Rien ne dépasse de la zone de contenu (hors tableau à défilement)."""
    trop = pg.evaluate("""() => { const p = document.querySelector('#page'); const w = p.getBoundingClientRect().right + 1;
        return Array.from(p.querySelectorAll('*')).filter(e => !e.closest('.tbl-wrap') && e.offsetParent !== null && e.getBoundingClientRect().right > w)
          .slice(0, 5).map(e => e.tagName + '.' + e.className); }""")
    assert not trop, f'{ou} : débordement {trop}'


def ouvrir(pg, base, lg, ancre='#/security', mode=''):
    pg.goto('about:blank')                       # API simulée remise à zéro
    pg.goto(f'{base}?lang={lg}{"&securite=" + mode if mode else ""}{ancre}')
    pg.wait_for_selector('#se-zone [role="tablist"]')


def ordre_severite(pg):
    """Lignes affichées : sévérité décroissante, non concernés en dernier."""
    lignes = pg.evaluate("""() => Array.from(document.querySelectorAll('#se-liste tbody tr')).map(tr => [
        (tr.querySelector('.sev').className.match(/sev-(\\w+)/) || [])[1], !!tr.querySelector('.sec-st-neutre')])""")
    assert lignes, 'liste vide'
    cles = [(nc, -RANG[s]) for s, nc in lignes]
    assert cles == sorted(cles), f'ordre de tri : {lignes[:12]}'
    return len(lignes)


def main() -> int:
    sortie = Path(sys.argv[1] if len(sys.argv) > 1 else Path.home() / 'captures' / 'ksocle-securite')
    sortie.mkdir(parents=True, exist_ok=True)
    srv, base = serveur()
    n = 0
    with sync_playwright() as p:
        nav = p.chromium.launch()
        for theme, schema in (('clair', 'light'), ('sombre', 'dark')):
            for lg in ('fr', 'en'):
                ctx = nav.new_context(viewport={'width': 1280, 'height': 900}, color_scheme=schema, locale=lg)
                pg = ctx.new_page()
                erreurs = []
                pg.on('pageerror', lambda e: erreurs.append(str(e)))
                suf = f'{theme}-{lg}'

                def capture(nom, plein=True):
                    nonlocal n
                    pg.mouse.move(2, 890)                  # pas de survol sur la capture
                    sans_cle_brute(pg, f'{nom}-{suf}')
                    sans_debordement(pg, f'{nom}-{suf}')
                    pg.screenshot(path=str(sortie / f'securite-{nom}-{suf}.png'), full_page=plein)
                    n += 1

                # Vulnérabilités (défaut : hors ligne, accord désactivé)
                ouvrir(pg, base, lg)
                assert pg.evaluate('document.documentElement.dataset.theme') == theme
                pg.wait_for_selector('#se-liste tbody tr')
                assert pg.get_attribute('#se-t-vulnerabilites', 'aria-selected') == 'true'
                assert pg.locator('#se-liste tbody tr').count() == 100                 # 100 premières, « afficher plus »
                ordre_severite(pg)
                lien = pg.locator('#se-liste tbody tr a.sec-id').first
                assert lien.get_attribute('target') == '_blank' and lien.get_attribute('rel') == 'noopener noreferrer'
                assert pg.locator('#se-liste a[href="#/updates"]').count() >= 1        # corrigé, mise à jour disponible
                assert pg.locator('#se-liste .sec-st-neutre').count() == 0             # non concernés en dernier (hors 100)
                assert pg.locator('a.nav-item[data-route="security"]').count() == 1
                capture('vulnerabilites', plein=False)
                pg.locator('[data-tout]').click()
                assert ordre_severite(pg) == 240
                assert pg.locator('#se-liste .sec-st-neutre').count() == 2
                pg.locator('#se-liste .sec-st-neutre').first.scroll_into_view_if_needed()
                pg.evaluate("window.scrollBy(0, 200)")
                capture('non-concernes', plein=False)

                # filtre : sévérité haute (compteur du résumé) + écosystème PyPI par la liste
                pg.locator('.sec-compteur[data-sev="haute"]').click()
                assert pg.get_attribute('.sec-compteur[data-sev="haute"]', 'aria-pressed') == 'true'
                assert 'sev=haute' in pg.evaluate('location.hash') and pg.input_value('#se-statut') == 'a_traiter'
                assert pg.locator('#se-liste tbody tr').count() == 3
                pg.select_option('#se-eco', 'PyPI')
                assert pg.locator('#se-liste tbody tr').count() == 0                    # PyPI haute : cryptography, non concerné
                pg.select_option('#se-eco', '')
                pg.fill('#se-q', 'openssl')
                pg.wait_for_function("document.querySelectorAll('#se-liste tbody tr').length === 1")
                pg.fill('#se-q', '')
                pg.wait_for_function("document.querySelectorAll('#se-liste tbody tr').length === 3")
                pg.evaluate('window.scrollTo(0, 0)')
                capture('filtre')
                pg.reload()                                                           # filtre gardé dans l'adresse
                pg.wait_for_selector('#se-liste tbody tr')
                assert pg.input_value('#se-sev') == 'haute' and pg.locator('#se-liste tbody tr').count() == 3

                # tri par colonne Paquet, au clavier
                pg.locator('#se-effacer').click()
                pg.locator('.sec-tri[data-tri="paquet"]').focus()
                pg.keyboard.press('Enter')
                assert pg.get_attribute('th:has(.sec-tri[data-tri="paquet"])', 'aria-sort') == 'ascending'
                paquets = pg.eval_on_selector_all('#se-liste .sec-paquet', 'l => l.map(e => e.textContent)')
                assert paquets == sorted(paquets, key=str.lower) or paquets == sorted(paquets)

                # vérification en cours, puis retour
                pg.locator('#se-verif').click()
                pg.wait_for_selector('#se-resume .sec-attente')
                assert pg.locator('#se-verif').is_disabled()
                assert pg.get_attribute('#se-verif', 'aria-busy') == 'true'
                pg.evaluate('window.scrollTo(0, 0)')
                capture('verification', plein=False)
                pg.wait_for_selector('#se-resume .sec-attente', state='detached', timeout=15000)
                assert pg.locator('#se-verif').is_enabled()
                pg.wait_for_selector('.toast')
                pg.wait_for_selector('.toast', state='detached', timeout=10000)

                # Durcissement
                pg.locator('#se-t-durcissement').click()
                assert 'onglet=durcissement' in pg.evaluate('location.hash')
                assert pg.locator('.sec-d').count() == 6
                assert pg.locator('.sec-d-non_fourni').count() == 1 and pg.locator('.sec-d-attention').count() == 1
                assert pg.locator('.sec-ports li').count() == 5
                capture('durcissement')

                # Réglages : accord désactivé par défaut, texte en gras
                pg.locator('#se-t-reglages').click()
                assert not pg.is_checked('#se-f-acces [data-c="actif"]')
                assert pg.locator('.sec-envoi b').count() == 1
                assert pg.locator('#se-u-deb').input_value() == ''                      # défaut : champ vide
                capture('reglages')

                # Hors ligne : bases importées, confirmation « Oublier »
                pg.locator('#se-t-hors_ligne').click()
                assert pg.locator('[data-oublier]').count() == 2
                capture('hors-ligne')
                pg.locator('[data-oublier="debian"]').click()
                pg.wait_for_selector('.dlg')
                assert 'debian-security-tracker.json.gz' in pg.inner_text('.dlg .dlg-texte')
                capture('oublier', plein=False)
                pg.locator('.dlg [data-r="non"]').click()

                # accord donné : bases en ligne, qui et quand
                ouvrir(pg, base, lg, '#/security?onglet=reglages', 'accord')
                assert pg.is_checked('#se-f-acces [data-c="actif"]')
                assert 'admin' in pg.inner_text('.sec-accord')
                capture('reglages-accord')
                pg.locator('#se-t-hors_ligne').click()
                assert pg.locator('[data-oublier]').count() == 0
                capture('hors-ligne-accord')

                # jamais vérifié, aucune base : état vide
                ouvrir(pg, base, lg, '#/security', 'vide')
                assert pg.locator('.sec-jamais').count() == 1 and pg.locator('#se-resume .note-warn').count() == 1
                capture('jamais')

                # liste lisible à 1024 px
                pg.set_viewport_size({'width': 1024, 'height': 800})
                ouvrir(pg, base, lg)
                pg.wait_for_selector('#se-liste tbody tr')
                largeur = pg.evaluate("() => { const w = document.querySelector('#se-liste .tbl-wrap'); return [w.scrollWidth, w.clientWidth]; }")
                assert largeur[0] <= largeur[1] + 1, f'tableau trop large à 1024 px : {largeur}'
                capture('vulnerabilites-1024', plein=False)
                pg.set_viewport_size({'width': 1280, 'height': 900})

                assert not erreurs, erreurs
                ctx.close()
        nav.close()
    srv.shutdown()
    print(f'{n} captures : {sortie}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
