#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Captures de la coupure automatique de l'interface d'administration (page web/charte/acces-exemple.html servie en
local, vrais écrans de socle/socle.js, API simulée, aucun accès réseau, aucun e-mail envoyé) :

- onglet Administration › Sécurité › Coupure automatique dans chaque état : désactivée (serveur d'envoi pas réglé),
  activée jamais contrôlée, surveillance active, hors ligne, en attente de coupure, après remise en service depuis la
  console, lecture seule (opérateur) ; activation pas à pas (avertissement en gras, case « accès à la console »,
  mot de passe redemandé, premier contrôle) ;
- bandeau global « coupure prévue » sur une autre page, bandeau neutre « interface coupée » (API en 503) ;
- page statique coupure.html (503) en clair et en sombre, servie avec la CSP de la réponse réelle ;
- écran de la console du socle immuable (question o/N), rendu dans un terminal 80 x 25, français et anglais.

Clair et sombre, français et anglais, à 1280 px (+ 1024 px pour l'onglet). Contrôles : aucune clé de texte non
traduite, aucune erreur JavaScript, rien ne déborde, interrupteur désactivé par défaut, onglet gardé dans l'adresse,
bandeau présent seulement en attente, page 503 sans script, sans ressource externe et sans détail de la faille.
Données fictives uniquement (appareil-01, admin1@exemple.test, CVE-2099-0001…).

    python3 tools/captures-coupure.py [dossier]   (défaut ~/captures/ksocle-coupure-cve ; Playwright + Chromium requis)
"""
import functools
import html
import http.server
import re
import sys
import textwrap
import threading
from pathlib import Path

from playwright.sync_api import sync_playwright

RACINE = Path(__file__).resolve().parents[1]
WEB = RACINE / 'ksocle' / 'web'
CONSOLE = RACINE.parent / 'socle-immuable' / 'bin'          # écran console du socle immuable (même workspace)
CLE_BRUTE = re.compile(r'\b(?:sec|cp|adm|commun|maj|refus|ex|reauth)\.[a-z][a-z0-9_]+\b')
CSP = "default-src 'none'; style-src 'unsafe-inline'"


class Silencieux(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *a):
        pass


def serveur():
    srv = http.server.ThreadingHTTPServer(('127.0.0.1', 0), functools.partial(Silencieux, directory=str(WEB)))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f'http://127.0.0.1:{srv.server_port}'


def sans_cle_brute(pg, ou):
    texte = pg.evaluate("""() => document.body.innerText + ' ' + Array.from(document.querySelectorAll('[title],[aria-label]'))
        .filter(e => e.offsetParent !== null).map(e => [e.title, e.getAttribute('aria-label')].join(' ')).join(' ')""")
    brutes = sorted(set(CLE_BRUTE.findall(texte)))
    assert not brutes, f'{ou} : clés non traduites {brutes}'


def sans_debordement(pg, ou):
    trop = pg.evaluate("""() => { const p = document.querySelector('#page'); if (!p) return []; const w = p.getBoundingClientRect().right + 1;
        return Array.from(p.querySelectorAll('*')).filter(e => !e.closest('.tbl-wrap') && e.offsetParent !== null && e.getBoundingClientRect().right > w)
          .slice(0, 5).map(e => e.tagName + '.' + e.className); }""")
    assert not trop, f'{ou} : débordement {trop}'
    large = pg.evaluate('document.documentElement.scrollWidth > innerWidth + 1')
    assert not large, f'{ou} : la page défile à l\'horizontale'


def ouvrir(pg, base, lg, mode, ancre='#/security?onglet=coupure', extra=''):
    pg.goto('about:blank')                       # API simulée remise à zéro
    pg.goto(f'{base}/charte/acces-exemple.html?lang={lg}&coupure={mode}{extra}{ancre}')
    if 'onglet=coupure' in ancre:
        pg.wait_for_selector('#se-cp .cp-grille, #se-cp .bandeau-erreur')


# ---------------------------------------------------------------------- écran console (terminal 80 x 25)
class EcranMemoire:
    def __init__(self):
        self.pages, self.invites = [], []

    def page(self, titre, lignes, pied='', choix=None):
        self.pages.append((titre, list(lignes), pied))

    def touche(self, attente):
        return 'ENTREE'

    def saisir(self, invite, defaut='', masque=False, attente=600):
        self.invites.append(invite)
        return ''                                 # Entrée = non (défaut N)

    def fin(self):
        pass


class SocleFictif:
    def reglages(self):
        return {'console': {'inactivite_min': 10, 'delai_confirmation_s': 120}}

    def coupure_etat(self):
        return {'coupee': True, 'depuis': 4102480800.0, 'declencheurs': [
            {'id': 'CVE-2099-0001', 'module': 'PyJWT', 'version': '2.8.0', 'severite': 'critique', 'corrigee': '2.10.0'},
            {'id': 'CVE-2099-0002', 'module': 'h11', 'version': '0.14.0', 'severite': 'haute', 'corrigee': ''}]}

    def coupure_maintenue(self, qui):
        pass

    def coupure_retablir(self, qui):
        return {'sortie': ''}


def grille_console(langue):
    """Rendu de Console.question_coupure tel que EcranCurses.page le dessine : bandeau de titre (ligne 0), lignes à
    partir de la ligne 2 repliées à 76 colonnes en x = 2, lignes « ! » mises en avant, saisie en ligne 22."""
    sys.path.insert(0, str(CONSOLE))
    import socle_console
    e = EcranMemoire()
    c = socle_console.Console(SocleFictif(), e, langue)
    c.qui = 'console (admin)'
    c.question_coupure()
    titre, lignes, _ = e.pages[0]
    h, larg = 25, 80
    ecran = [[(' ' * larg, '')] for _ in range(h)]
    ecran[0] = [((' ' + titre).ljust(larg - 1)[:larg - 1] + ' ', 'bandeau')]
    y = 2
    for l in lignes:
        attr = ''
        if l.startswith('!'):
            l, attr = l[1:], 'fort'
        retrait = len(l) - len(l.lstrip(' '))
        for m in textwrap.wrap(l, max(20, larg - 4), subsequent_indent=' ' * (retrait + 2), drop_whitespace=False) or ['']:
            if y >= h - 4:
                break
            assert len(m) <= larg - 3, f'ligne trop longue pour 80 colonnes : {m!r}'
            ecran[y] = [('  ', ''), (m.ljust(larg - 2), attr)]
            y += 1
    ecran[h - 3] = [('  ' + e.invites[0], 'saisie')]          # curseur posé juste après l'invite
    return ecran, '\n'.join(l for _, ls, _ in e.pages for l in ls) + e.invites[0]


def html_console(ecran, langue):
    css = ("body{margin:0;background:#1b1b1b;display:flex;align-items:center;justify-content:center;min-height:100vh}"
           ".term{background:#000;color:#d0d0d0;font:16px/1.25 'DejaVu Sans Mono','JetBrains Mono',monospace;padding:14px 16px;"
           "border:1px solid #444;border-radius:4px;white-space:pre}.bandeau{background:#00a6b2;color:#000;font-weight:bold}"
           ".fort{color:#ffd75f;font-weight:bold}.saisie{color:#fff}.curseur{background:#d0d0d0;color:#000}")
    lignes = []
    for i, morceaux in enumerate(ecran):
        s = ''.join(f'<span class="{a}">{html.escape(t)}</span>' if a else html.escape(t) for t, a in morceaux)
        if i == len(ecran) - 3:
            s += '<span class="curseur"> </span>'
        lignes.append(s)
    return f'<!DOCTYPE html><html lang="{langue}"><meta charset="utf-8"><style>{css}</style><body><div class="term">' + '\n'.join(lignes) + '</div></body></html>'


def main() -> int:
    sortie = Path(sys.argv[1] if len(sys.argv) > 1 else Path.home() / 'captures' / 'ksocle-coupure-cve')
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
                    pg.mouse.move(2, 890)
                    sans_cle_brute(pg, f'{nom}-{suf}')
                    sans_debordement(pg, f'{nom}-{suf}')
                    pg.screenshot(path=str(sortie / f'coupure-{nom}-{suf}.png'), full_page=plein)
                    n += 1

                # désactivée (défaut), serveur d'envoi pas réglé
                ouvrir(pg, base, lg, 'inactive')
                assert pg.evaluate('document.documentElement.dataset.theme') == theme
                assert pg.get_attribute('#se-t-coupure', 'aria-selected') == 'true'
                assert not pg.is_checked('#se-cp-actif') and pg.get_attribute('#se-cp-actif', 'role') == 'switch'
                assert pg.locator('.cp-avert b').count() == 1 and pg.locator('.cp-smtp a[href="#/alerts"]').count() == 1
                assert pg.locator('#se-cp-verif').is_disabled() and pg.locator('#se-cp-essai').is_disabled()
                assert pg.locator('#socle-cp-bandeau').count() == 0
                assert pg.locator('.cp-modules tbody tr').count() == 5
                capture('inactive')
                pg.check('#se-cp-actif')
                pg.locator('#se-cp-f button[type="submit"]').click()
                assert pg.locator('#se-cp-f [data-err]').inner_text().strip()
                assert pg.get_attribute('#se-cp-e0', 'aria-invalid') == 'true'

                # activation pas à pas (serveur d'envoi réglé)
                ouvrir(pg, base, lg, 'inactive', extra='&smtp=1')
                pg.fill('#se-cp-e0', 'admin1@exemple.test')
                pg.fill('#se-cp-e1', 'admin2@exemple.test')
                pg.check('#se-cp-actif')
                pg.locator('#se-cp-f button[type="submit"]').click()
                pg.wait_for_selector('.dlg #cp-compris')
                assert pg.locator('.dlg [data-r="oui"]').is_disabled() and pg.locator('.dlg .cp-avert b').count() == 1
                pg.check('.dlg #cp-compris')
                capture('activation', plein=False)
                pg.locator('.dlg [data-r="oui"]').click()
                pg.wait_for_selector('.dlg #ra-v')                       # mot de passe ou code TOTP redemandé
                pg.fill('.dlg #ra-v', 'motdepasse-fictif')
                capture('activation-confirmation', plein=False)
                pg.locator('.dlg button[type="submit"]').click()
                pg.wait_for_selector('.cp-surv .resultat.attente')
                assert pg.is_checked('#se-cp-actif')
                pg.wait_for_selector('.cp-surv .resultat.ok', timeout=15000)
                pg.wait_for_selector('.toast', state='detached', timeout=15000)

                # activée, jamais contrôlée
                ouvrir(pg, base, lg, 'jamais')
                assert pg.locator('.cp-surv .resultat.attention').count() == 1
                capture('jamais')

                # surveillance active, « Vérifier maintenant » qui passe en cours puis revient
                ouvrir(pg, base, lg, 'ok')
                assert pg.locator('.cp-surv .pill-ok').count() >= 1 and pg.locator('.cp-surv .specs li').count() >= 3
                assert pg.locator('.cp-modules .pill').filter(has_text=re.compile('embarqu|embedded', re.I)).count() == 1
                capture('ok')
                pg.locator('#se-cp-verif').click()
                pg.wait_for_selector('.cp-surv .resultat.attente')
                capture('verification', plein=False)
                pg.wait_for_selector('.cp-surv .resultat.ok', timeout=15000)
                pg.wait_for_selector('.toast', state='detached', timeout=15000)

                # hors ligne : bien visible, en tête de l'onglet
                ouvrir(pg, base, lg, 'hors_ligne')
                assert pg.locator('.cp-alerte.cp-hors-ligne[role="alert"]').count() == 1
                assert pg.locator('[data-etat="coupure"] .point.ko').count() == 1
                capture('hors-ligne')

                # en attente : déclencheurs, heure prévue, bandeau global
                ouvrir(pg, base, lg, 'attente')
                assert pg.locator('.cp-attente .cp-decl li').count() == 2
                pg.wait_for_selector('#socle-cp-bandeau')
                assert 'CVE-2099-0001' in pg.inner_text('#socle-cp-bandeau')
                assert pg.locator('.cp-decl a[target="_blank"][rel="noopener noreferrer"]').count() == 2
                assert pg.locator('.cp-fige').count() == 1 and pg.locator('#se-cp-f button[type="submit"]').is_disabled()
                assert pg.locator('#se-cp-actif').is_disabled() and pg.locator('#se-cp-e0').is_disabled()
                capture('attente')

                # après remise en service depuis la console
                ouvrir(pg, base, lg, 'retablie')
                assert pg.locator('.cp-retablie').count() == 1 and pg.locator('#socle-cp-bandeau').count() == 0
                capture('retablie')

                # opérateur : lecture seule
                ouvrir(pg, base, lg, 'ok', extra='&role=operator')
                assert pg.locator('#se-cp-actif').is_disabled() and pg.locator('#se-cp-f button[type="submit"]').count() == 0
                assert pg.locator('#se-cp-verif').is_enabled()
                assert '***@' in pg.input_value('#se-cp-e0')                          # adresses masquées par l'API
                capture('lecture-seule')

                # opérateur pendant une attente : vue réduite (ni CVE, ni module), heure prévue et bandeau quand même
                ouvrir(pg, base, lg, 'attente', extra='&role=operator')
                pg.wait_for_selector('#socle-cp-bandeau')
                assert 'CVE' not in pg.inner_text('#socle-cp-bandeau') and pg.locator('.cp-attente').count() == 1
                assert pg.locator('.cp-decl').count() == 0
                capture('attente-operateur')

                # installation sans pare-feu (conteneur) : coupure par l'appli seulement
                ouvrir(pg, base, lg, 'ok', extra='&protection=applicative')
                assert pg.locator('.cp-applicative').count() == 1
                capture('applicative')

                # bandeau global sur une autre page
                ouvrir(pg, base, lg, 'attente', ancre='#/access')
                pg.wait_for_selector('#socle-cp-bandeau')
                pg.wait_for_selector('.socle-onglets')
                capture('bandeau', plein=False)
                pg.locator('#socle-cp-bandeau a').click()
                pg.wait_for_selector('#se-cp .cp-attente')
                assert 'onglet=coupure' in pg.evaluate('location.hash')

                # interface coupée pendant la session : bandeau neutre, sans détail
                ouvrir(pg, base, lg, 'coupee', ancre='#/access')
                pg.wait_for_selector('#socle-cp-bandeau')
                assert 'CVE' not in pg.inner_text('#socle-cp-bandeau')
                capture('bandeau-coupee', plein=False)

                # 1024 px
                pg.set_viewport_size({'width': 1024, 'height': 800})
                for mode in ('inactive', 'attente'):
                    ouvrir(pg, base, lg, mode)
                    capture(f'{mode}-1024')
                pg.set_viewport_size({'width': 1280, 'height': 900})

                assert not erreurs, erreurs
                ctx.close()

            # page 503 statique, avec la CSP de la réponse réelle
            ctx = nav.new_context(viewport={'width': 1280, 'height': 900}, color_scheme=schema)
            pg = ctx.new_page()
            plaintes = []
            pg.on('console', lambda m: plaintes.append(m.text) if m.type in ('error', 'warning') and '503' not in m.text else None)
            pg.on('request', lambda r: plaintes.append('requête ' + r.url) if not r.url.endswith('/coupee') else None)
            pg.route('**/coupee', lambda r: r.fulfill(status=503, body=(WEB / 'socle' / 'coupure.html').read_bytes(),
                                                       headers={'Content-Type': 'text/html; charset=utf-8', 'Content-Security-Policy': CSP}))
            pg.goto(f'{base}/coupee')
            texte = pg.inner_text('body')
            assert 'console' in texte.lower() and 'CVE' not in texte and not re.search(r'\d{4}-\d{2}-\d{2}', texte)
            assert pg.locator('script, img, link, iframe').count() == 0 and pg.locator('[lang="en"]').count() == 1
            assert not plaintes, plaintes
            pg.screenshot(path=str(sortie / f'coupure-page-503-{theme}.png'), full_page=True)
            n += 1
            ctx.close()

        # écran de la console (terminal 80 x 25)
        if CONSOLE.is_dir():
            for lg in ('fr', 'en'):
                ecran, texte = grille_console(lg)
                assert 'CVE-2099-0001' in texte and ('(o/N)' in texte if lg == 'fr' else '(y/N)' in texte)
                ctx = nav.new_context(viewport={'width': 900, 'height': 640})
                pg = ctx.new_page()
                pg.set_content(html_console(ecran, lg))
                pg.locator('.term').screenshot(path=str(sortie / f'coupure-console-{lg}.png'))
                n += 1
                ctx.close()
        else:
            print(f'écran console non rendu : {CONSOLE} absent')
        nav.close()
    srv.shutdown()
    print(f'{n} captures : {sortie}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
