# SPDX-License-Identifier: AGPL-3.0-or-later
"""Accès au navigateur : mot de passe pour la double authentification, jetons d'un compte supprimé, motif d'un refus OIDC."""
import time

import pytest

pytest.importorskip("playwright.sync_api")

from test_coquille_page import MDP, site  # noqa: E402,F401

from ksocle.admin.acces import Identite, totp_a  # noqa: E402


@pytest.fixture
def page(site):                                                     # noqa: F811
    from playwright.sync_api import sync_playwright
    url, s = site
    s.acces.creer_local("chef", MDP, "admin", False)
    s.stock.ecrire("UPDATE socle_comptes SET totp_etat='off'")
    with sync_playwright() as p:
        b = p.chromium.launch()
        cx = b.new_context(locale="fr-FR", viewport={"width": 1400, "height": 900})
        pg = cx.new_page()
        pg.erreurs = []
        pg.on("pageerror", lambda e: pg.erreurs.append(str(e)))
        pg.url_site, pg.s = url, s
        yield pg
        assert not pg.erreurs
        b.close()


def entrer(pg, route=""):
    r = pg.context.request.post(pg.url_site + "/api/v1/auth/login", data={"username": "chef", "password": MDP}, headers={"X-Requested-With": "essai"})
    assert r.status == 200, r.text()
    pg.goto(pg.url_site + "/#/" + route)


def test_totp_demande_le_mot_de_passe(page):
    etat = lambda: page.s.stock.lire("SELECT totp_etat FROM socle_comptes")[0]      # noqa: E731
    entrer(page)
    page.wait_for_selector(".sidenav")
    page.evaluate("void ouvrirMonCompte()")
    page.fill("#mc-tp", "un-mot-de-passe-faux")
    page.click("#mc-act")
    page.wait_for_selector(".form-erreur:not(:empty)")
    assert etat()[0] == "off"
    page.fill("#mc-tp", MDP)
    with page.expect_response("**/totp/start") as r:
        page.click("#mc-act")
    sec = r.value.json()["totp_secret"]
    page.wait_for_selector("#mc-t")
    page.fill("#mc-t", totp_a(sec, int(time.time())))
    page.press("#mc-t", "Enter")
    page.wait_for_selector(".btn-danger:has-text('Désactiver')")
    assert etat()[0] == "on"
    page.fill("#mc-tp", MDP)
    page.fill("#mc-t", totp_a(sec, int(time.time()) + 30))
    page.press("#mc-t", "Enter")
    page.wait_for_selector("#mc-act")
    assert etat()[0] == "off"


def test_jetons_du_compte_supprime_proposes(page):
    s = page.s
    s.acces.creer_local("parti", MDP, "admin", False)
    s.acces.creer_jeton(Identite("parti", "admin", "local"), "jeton-ci", "admin", 30)
    entrer(page, "access")
    page.click("[data-suppr='parti']")
    page.wait_for_selector(".case:has-text('jeton-ci')")
    assert page.is_checked("[data-option]")
    page.click("[data-r=oui]")
    page.wait_for_selector("[role=dialog] input[type=password]")
    page.fill("[role=dialog] input[type=password]", MDP)
    page.press("[role=dialog] input[type=password]", "Enter")
    fin = time.time() + 10
    while len(s.acces.lister_locaux()) > 1 and time.time() < fin:
        page.wait_for_timeout(50)
    assert len(s.acces.lister_locaux()) == 1 and not s.stock.lire("SELECT 1 FROM socle_jetons")


def test_motif_de_l_adresse_jamais_affiche(page):
    with page.expect_response("**/auth/methods?erreur=*"):
        page.goto(page.url_site + "/?erreur=Appelez%20le%200123456789")
    page.wait_for_selector("input[type=password]")
    assert "0123456789" not in page.content()
    page.goto(page.url_site + "/?erreur=" + page.s.acces.noter_retour("connexion refusée par le fournisseur"))
    page.wait_for_selector("text=connexion refusée par le fournisseur")


@pytest.mark.parametrize("mode", ["appliance", "docker"])
def test_phrase_docker_hors_appliance(page, mode):
    """« Fichier déposé est réservé aux appliances » : jamais dit sur une appliance."""
    page.goto(page.url_site)
    page.wait_for_selector("input[type=password]")
    dit = page.evaluate("""async mode => { const app = document.createElement('div'); document.body.append(app);
      const vrai = window.fetch; window.fetch = async () => new Response(JSON.stringify({ mode, active: true, actuelle: '1', source: { type: 'github' } }), { headers: { 'Content-Type': 'application/json' } });
      ecranMisesAJour(app, { signal: null, actif: () => true, intervalle() {}, surNettoyage() {} });
      for (let i = 0; i < 100 && !app.querySelector('[name=mj-type]'); i++) await new Promise(r => setTimeout(r, 20));
      window.fetch = vrai; return [!!app.querySelector('[name=mj-type]'), app.textContent.includes('est réservé aux appliances')]; }""", mode)
    assert dit == [True, mode == "docker"]


def test_etape_de_l_assistant_dite_a_l_ecran(page):
    """L'écran d'une étape sait laquelle : « Système immuable » n'y montre que sa carte."""
    entrer(page)
    page.wait_for_selector(".sidenav")
    page.evaluate("SOCLE_ECRANS.alerts.fn = (p, c) => { window.vueEtape = c.etape; }; location.hash = '#/setup?etape=alertes'")
    fin = time.time() + 10
    while not page.evaluate("window.vueEtape") and time.time() < fin:
        page.wait_for_timeout(50)
    assert page.evaluate("window.vueEtape") == "alertes"
