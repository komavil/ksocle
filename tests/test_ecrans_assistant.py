# SPDX-License-Identifier: AGPL-3.0-or-later
"""Assistant de premier démarrage, connexion et page Sécurité au navigateur : textes justes sur une appliance, choix explicite de
la double authentification, réseau absent dit en une phrase."""
import pytest

pytest.importorskip("playwright.sync_api")
pytest.importorskip("uvicorn")
from test_coquille_page import MDP, site  # noqa: E402,F401

APPLIANCE = pytest.mark.parametrize("site", [{"appliance": True}], indirect=True)


@pytest.fixture
def pg():
    from playwright.sync_api import sync_playwright
    with sync_playwright() as p:
        b = p.chromium.launch()
        page = b.new_context(locale="fr-FR").new_page()
        erreurs = []
        page.on("pageerror", lambda e: erreurs.append(str(e)))
        yield page
        b.close()
        assert not erreurs


def compte(pg, url, s):
    pg.goto(url + "/")
    pg.fill("#w-code", s.acces.code_enrolement())
    vu = pg.locator(".wiz-main").inner_text()
    pg.click("button[type=submit]")
    pg.fill("#w-p", MDP)
    pg.fill("#w-p2", MDP)
    pg.click("button[type=submit]")
    pg.wait_for_selector("#w-sans")
    return vu


@APPLIANCE
def test_appliance_continuer_sans_et_textes(site, pg):  # noqa: F811
    url, s = site
    vu = compte(pg, url, s)
    assert "sudo" not in vu and "docker" not in vu
    pg.click("#w-sans")
    pg.click("#mach-ok")
    pg.click("#w-suite")
    fin = pg.locator(".wiz-main").inner_text()
    assert "Réinitialiser l'accès administrateur" in fin and "sudo" not in fin and "docker" not in fin
    assert s.stock.lire("SELECT totp_etat FROM socle_comptes")[0][0] == "off"
    html = pg.evaluate("() => { const z = document.createElement('div'); formDestination(z, { type: 'local' }); return z.innerText || z.textContent; }")
    assert "Dossier sur l'appliance" in html and "conteneur" not in html
    pg.click("#w-ouvrir")
    pg.wait_for_selector(".tb-setup:not([hidden])")
    assert ": 2 étapes faites sur " in pg.get_attribute(".tb-setup", "aria-label")


def test_conteneur_garde_ses_commandes(site, pg):  # noqa: F811
    url, s = site
    assert "docker exec essai essai-ctl enroll-code --new" in compte(pg, url, s)
    assert pg.evaluate("t('oidc.e_autre') + t('ac.o_emetteur_aide')").count("well-known") == 1
    html = pg.evaluate("() => { const z = document.createElement('div'); formDestination(z, { type: 'local' }); return z.textContent; }")
    assert "Dossier dans le conteneur" in html


@pytest.mark.parametrize("choix", ["sans", "exige"])
def test_assistant_quitte_choix_a_la_connexion(site, pg, choix):  # noqa: F811
    url, s = site
    compte(pg, url, s)
    if choix == "exige":
        s.acces.reinit_totp("essai-admin")
    pg.goto("about:blank")
    pg.goto(url + "/")
    pg.fill("#cx-u", "essai-admin")
    pg.fill("#cx-p", MDP)
    pg.click("button[type=submit]")
    pg.wait_for_selector("#cx-t")
    if choix == "exige":
        assert pg.locator("#cx-sans").count() == 0
        return
    assert "assistant a été quitté" in pg.locator(".lead").inner_text()
    pg.click("#cx-sans")
    pg.wait_for_selector("#main h1")
    assert s.stock.lire("SELECT totp_etat FROM socle_comptes")[0][0] == "off"


def injoignable(source, e):
    return {"source": source, "cle": "securite.injoignable", "params": {"url": "https://exemple.org/", "e": e}}


@pytest.mark.parametrize("raison, une_phrase", [("[Errno -3] Temporary failure in name resolution", True),
                                                ("[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed", False)])
def test_securite_sans_internet(site, pg, raison, une_phrase):  # noqa: F811
    url, s = site
    s.acces.creer_local("chef", MDP, "admin", False)
    from ksocle.admin.securite import _ecrire_json
    r = s.securite._controler("manuel")
    r["erreurs"] = [injoignable("debian", raison), {"source": "debian", "cle": "securite.base_absente", "params": {"base": "Debian"}}, injoignable("osv", raison)]
    _ecrire_json(s.securite._f("resultat.json"), r)
    pg.request.post(url + "/api/v1/auth/login", data={"username": "chef", "password": MDP}, headers={"X-Requested-With": "essai"})
    pg.goto(url + "/#/security")
    pg.wait_for_selector("#se-resume .sec-resume")
    texte = pg.locator("#se-resume").inner_text()
    assert ("pas d'accès à Internet" in texte) is une_phrase and ("Erreurs de la dernière" in texte) is not une_phrase
    if une_phrase:
        assert "(Base Debian, Base OSV)" in texte and "name resolution" not in texte
