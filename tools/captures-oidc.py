#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Captures de la connexion OIDC (page web/charte/acces-exemple.html servie en local, vrais écrans de socle/socle.js,
API simulée) : onglet OIDC pour plusieurs fournisseurs (Keycloak, Entra ID, Pocket ID, Google), confirmation avant
d'écraser des champs saisis, résultat de « Tester la connexion » (fenêtre du fournisseur simulée), écran de connexion
avec et sans OIDC (formulaire en haut, bouton OIDC en dessous), étape « Connexion OIDC » de l'assistant de premier
démarrage ; clair et sombre, français et anglais.

Contrôles au navigateur : focus initial sur l'identifiant, ordre formulaire → « ou » → bouton OIDC, pas de bouton sans
OIDC (focus sur l'identifiant), préremplissage par fournisseur, retour au fournisseur précédent si on refuse
d'écraser, ajout d'un groupe reçu à un rôle, aucune clé de texte non traduite visible, aucune erreur JavaScript.

    python3 tools/captures-oidc.py [dossier]     (défaut ~/captures/ksocle-oidc ; Playwright + Chromium requis)
"""
import functools
import http.server
import re
import sys
import threading
from pathlib import Path

from playwright.sync_api import sync_playwright

WEB = Path(__file__).resolve().parents[1] / 'ksocle' / 'web'
# clé de texte restée brute (t() rend la clé quand le texte manque) : préfixes des textes du socle
CLE_BRUTE = re.compile(r'\b(?:oidc|ac|cnx|wiz|ong|commun|role|source|ses|jt|adm|refus|ex)\.[a-z][a-z0-9_]+\b')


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


def onglet_oidc(pg, base, lg, fournisseur):
    pg.goto('about:blank')                       # API simulée remise à zéro même si l'adresse est la même
    pg.goto(f'{base}?lang={lg}&fournisseur={fournisseur}#/access?onglet=oidc')
    pg.wait_for_selector('#ac-oidc .fourn-grille')
    assert pg.eval_on_selector('#ac-oidc input[name$="-fourn"]:checked', 'r => r.value') == fournisseur
    assert pg.locator('#ac-oidc [role="radiogroup"]').count() == 2           # fournisseur, type de client


def main() -> int:
    sortie = Path(sys.argv[1] if len(sys.argv) > 1 else Path.home() / 'captures' / 'ksocle-oidc')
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

                # onglet OIDC : quatre fournisseurs enregistrés
                for f in ('keycloak', 'entra', 'pocketid', 'google'):
                    onglet_oidc(pg, base, lg, f)
                    assert pg.evaluate('document.documentElement.dataset.theme') == theme
                    if f == 'pocketid':      # client public : pas de champ secret
                        assert pg.locator('#ac-oidc [data-secret]').is_hidden()
                    if f == 'google':        # pas de déconnexion chez Google
                        assert pg.locator('#ac-oidc [data-ligne-postlo]').is_hidden()
                        assert pg.locator('#ac-oidc [data-sans-fin]').is_visible()
                    sans_cle_brute(pg, f'oidc-{f}-{suf}')
                    pg.screenshot(path=str(sortie / f'oidc-{f}-{suf}.png'), full_page=True)
                    n += 1

                # changer de fournisseur avec un émetteur saisi : confirmation ; refus = retour à Keycloak
                onglet_oidc(pg, base, lg, 'keycloak')
                pg.locator('#ac-oidc label.fourn:has(input[value="okta"])').click()
                pg.wait_for_selector('.dlg')
                assert 'Okta' in pg.locator('.dlg .dlg-texte').inner_text()
                sans_cle_brute(pg, f'confirmation-{suf}')
                pg.screenshot(path=str(sortie / f'oidc-confirmation-{suf}.png'))
                n += 1
                pg.locator('.dlg [data-r="non"]').click()
                assert pg.eval_on_selector('#ac-oidc input[name$="-fourn"]:checked', 'r => r.value') == 'keycloak'
                assert 'idp.exemple.lan' in pg.input_value('#ac-oidc [data-c="emetteur"]')
                # accepter : modèle Okta prérempli, parties {…} mises en évidence
                pg.locator('#ac-oidc label.fourn:has(input[value="okta"])').click()
                pg.locator('.dlg [data-r="oui"]').click()
                assert pg.input_value('#ac-oidc [data-c="emetteur"]') == 'https://{org}.okta.com/oauth2/default'
                assert pg.input_value('#ac-oidc [data-c="portees"]') == 'openid profile email groups'
                assert pg.locator('#ac-oidc mark.a-remplacer').count() == 1
                assert pg.locator('#ac-oidc [data-sale]').is_visible()
                pg.locator('#ac-oidc [data-c="emetteur"]').scroll_into_view_if_needed()
                pg.screenshot(path=str(sortie / f'oidc-modele-{suf}.png'))
                n += 1

                # « Tester la connexion » : fenêtre du fournisseur (simulée), attente, résultat
                for f in ('keycloak', 'entra'):
                    onglet_oidc(pg, base, lg, f)
                    with pg.expect_popup() as fen:
                        pg.locator('#ac-oidc [data-essai]').click()
                    fen.value.wait_for_url('**ecran=essai**')         # adresse posée après la réponse du serveur
                    assert fen.value.locator('.resultat.ok').count() == 1
                    pg.wait_for_selector('#ac-oidc .resultat.attente')
                    pg.wait_for_selector('#ac-oidc .essai-res', timeout=15000)
                    fen.value.close()
                    if f == 'entra':
                        assert pg.locator('#ac-oidc .note-warn').count() == 1          # aucun rôle
                        b = pg.locator('#ac-oidc [data-ajout-g="0"][data-ajout-r="o"]')
                        b.click()
                        assert b.is_disabled()
                        assert pg.locator('#ac-oidc .grp-oidc').nth(1).locator('.jeton').count() == 1
                    pg.locator('#ac-oidc .essai-claims summary').click()
                    assert pg.locator('#ac-oidc .essai-claims tbody tr').count() > 5
                    assert '•••' in pg.locator('#ac-oidc .essai-claims').inner_text()
                    sans_cle_brute(pg, f'essai-{f}-{suf}')
                    # résultat en haut de la fenêtre, sous la barre du haut (collante)
                    pg.evaluate("window.scrollTo(0, document.querySelector('#ac-oidc [data-res]').getBoundingClientRect().top + window.scrollY - 70)")
                    pg.screenshot(path=str(sortie / f'oidc-essai-{f}-{suf}.png'))
                    n += 1

                # écran de connexion avec OIDC : formulaire en haut (focus sur l'identifiant), « ou », bouton OIDC dessous
                pg.goto(f'{base}?lang={lg}&ecran=connexion&oidc=1')
                pg.wait_for_selector('#cx-oidc')
                pg.wait_for_function("document.activeElement && document.activeElement.id === 'cx-u'")
                ordre = pg.evaluate("""() => { const b = document.querySelector('#cx-oidc'), o = document.querySelector('.auth-card .ou'), f = document.querySelector('#f-cnx');
                    const avant = (x, y) => !!(x.compareDocumentPosition(y) & Node.DOCUMENT_POSITION_FOLLOWING); return avant(f, o) && avant(o, b); }""")
                assert ordre
                assert 'Keycloak' in pg.text_content('#cx-oidc')
                sans_cle_brute(pg, f'connexion-oidc-{suf}')
                pg.screenshot(path=str(sortie / f'connexion-oidc-{suf}.png'))
                for _ in range(3):               # identifiant → mot de passe → Se connecter → bouton OIDC
                    pg.keyboard.press('Tab')
                assert pg.evaluate('document.activeElement.id') == 'cx-oidc'
                pg.goto(f'{base}?lang={lg}&fournisseur=entra&ecran=connexion&oidc=1')
                pg.wait_for_selector('#cx-oidc')
                assert "Compte Microsoft de l'entreprise" in pg.text_content('#cx-oidc')
                pg.screenshot(path=str(sortie / f'connexion-oidc-entra-{suf}.png'))
                # sans OIDC : écran inchangé, focus sur l'identifiant
                pg.goto(f'{base}?lang={lg}&ecran=connexion&oidc=0')
                pg.wait_for_selector('#f-cnx')
                pg.wait_for_function("document.activeElement && document.activeElement.id === 'cx-u'")
                assert pg.locator('#cx-oidc').count() == 0 and pg.locator('.auth-card .ou').count() == 0
                sans_cle_brute(pg, f'connexion-sans-{suf}')
                pg.screenshot(path=str(sortie / f'connexion-sans-oidc-{suf}.png'))
                n += 3

                # assistant de premier démarrage : compte, puis « Connexion OIDC » (choix Pocket ID, sans confirmation)
                pg.goto(f'{base}?lang={lg}&ecran=assistant')
                pg.wait_for_selector('#w-p')
                pg.fill('#w-p', 'un-long-mot-de-passe')
                pg.fill('#w-p2', 'un-long-mot-de-passe')
                pg.locator('#w-f button[type="submit"]').click()
                pg.wait_for_selector('#w-oidc .fourn-grille')
                pg.locator('#w-oidc label.fourn:has(input[value="pocketid"])').click()
                assert pg.locator('.dlg').count() == 0
                assert pg.input_value('#w-oidc [data-c="emetteur"]') == 'https://{hôte}'
                assert pg.input_value('#w-oidc [data-c="portees"]') == 'openid profile email groups'
                sans_cle_brute(pg, f'assistant-{suf}')
                pg.screenshot(path=str(sortie / f'assistant-oidc-{suf}.png'), full_page=True)
                n += 1
                assert not erreurs, erreurs
                ctx.close()
        nav.close()
    srv.shutdown()
    print(f'{n} captures : {sortie}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
