# SPDX-License-Identifier: AGPL-3.0-or-later
"""Coquille commune (web/socle/langue.js, noyau.js, coquille.js) au navigateur, avec le vrai serveur ksocle.admin : premier
démarrage, étape propre de l'appli, menu, routage, pages offertes, session perdue, téléphone, français et anglais."""
import socket
import threading
import time
from pathlib import Path

import pytest

import ksocle

pytest.importorskip("fastapi")
pytest.importorskip("uvicorn")
pytest.importorskip("playwright.sync_api")

from ksocle.admin import Appli, Socle  # noqa: E402

WEB = Path(ksocle.chemin_web())
MDP = "un-long-mot-de-passe"
SCRIPTS = ("langue", "noyau", "i18n", "aide", "setup", "socle", "coquille")
PAGE = f"""<!DOCTYPE html><html lang="fr" data-appli="essai"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><meta name="color-scheme" content="dark light">
<script src="/socle/prefs.js"></script><link rel="stylesheet" href="/charte/charte.css">
{"".join(f'<link rel="stylesheet" href="/socle/{f}.css">' for f in ("socle", "aide", "setup", "coquille"))}</head><body>
{"".join(f'<script src="/socle/{f}.js"></script>' for f in SCRIPTS)}<script src="/app.js"></script></body></html>"""
APP = """'use strict';
textes([['e.accueil', 'Objets', 'Objects'], ['e.fiche', 'Fiche', 'Record'], ['e.machine', 'Machine', 'Machine'], ['e.sys', 'Système maison', 'Own system']]);
window.SOCLE = { appli: 'essai', accueil: '#/', marque: () => '<b>essai</b>', fonctions: ['e.accueil'],
  etapesInstallation: [{ id: 'machine', titre: 'e.machine', rendre: (z, { suite, session }) => {
    z.innerHTML = '<input id="nom-machine"><button type="button" class="btn btn-primary" id="mach-ok">ok</button>';
    $('#mach-ok', z).addEventListener('click', () => { window.sessionVue = session; suite(); }); } }] };
const ico = '<svg class="ico" viewBox="0 0 24 24"><circle cx="12" cy="12" r="6"/></svg>';
window.fermes = 0;
coquille({ nom: 'essai', sousTitre: 'e.accueil', menu: [{ titre: 'e.accueil', entrees: [{ route: '', cle: 'e.accueil', ico }, { route: 'cache', cle: 'e.sys', ico, role: 'admin' }] }],
  adminEnPlus: [{ route: 'system', cle: 'e.sys', ico, role: 'admin', avant: 'audit' }],
  ecrans: { '': { titre: 'e.accueil', fn: (p, c) => { p.innerHTML = '<h1>accueil</h1>'; c.surNettoyage(() => { window.fermes++; }); } },
    fiche: { titre: 'e.fiche', nav: '', fn: async (p, c) => { p.innerHTML = '<h1>fiche ' + esc(c.segments[0]) + ' ' + esc(c.params.get('o')) + '</h1>'; } },
    casse: { titre: 'e.fiche', fn: async () => { throw new Error('<img src=x onerror=1>'); } },
    system: { titre: 'e.sys', role: 'admin', fn: p => { p.innerHTML = '<h1>système maison</h1>'; } } } });
compteurNav('', 4, 'ko');
"""


@pytest.fixture
def site(tmp_path, request):
    import uvicorn
    from fastapi import FastAPI
    from fastapi.responses import HTMLResponse, Response
    from fastapi.staticfiles import StaticFiles
    app = FastAPI()
    s = Socle(Appli("essai", "1.0.0", tmp_path, tmp_path / "essai.sqlite", etapes_installation=("machine",),
                    pages=("setup", "security", "alerts", "logs", "audit", "about", "ports"), **getattr(request, "param", {})))
    s.installer(app)
    app.add_api_route("/", lambda: HTMLResponse(PAGE, headers={"Content-Security-Policy": "default-src 'self'; img-src 'self' data:"}))
    app.add_api_route("/app.js", lambda: Response(APP, media_type="text/javascript"))
    app.mount("/socle", StaticFiles(directory=WEB / "socle"))
    app.mount("/charte", StaticFiles(directory=WEB / "charte"))
    prise = socket.socket()
    prise.bind(("127.0.0.1", 0))
    srv = uvicorn.Server(uvicorn.Config(app, log_level="error"))
    fil = threading.Thread(target=srv.run, kwargs={"sockets": [prise]}, daemon=True)
    fil.start()
    fin = time.time() + 10
    while not srv.started and time.time() < fin:
        threading.Event().wait(0.02)
    yield f"http://127.0.0.1:{prise.getsockname()[1]}", s
    srv.should_exit = True
    fil.join(10)
    s.stock.fermer()


def test_coquille(site):
    from playwright.sync_api import sync_playwright
    url, s = site
    with sync_playwright() as p:
        b = p.chromium.launch()
        cx = b.new_context(locale="fr-FR", viewport={"width": 1400, "height": 900})
        pg = cx.new_page()
        erreurs = []
        pg.on("pageerror", lambda e: erreurs.append(str(e)))
        pg.goto(url + "/#/fiche/a%20b?o=x")
        # premier démarrage : code, compte, étape propre de l'appli, fin
        code = (s.appli.donnees / "secrets" / "enroll-code").read_text().strip()
        pg.fill("main input, .wiz input", code)
        pg.click(".wiz button[type=submit]")
        pg.wait_for_selector("input[autocomplete=username]")
        pg.fill("input[autocomplete=username]", "chef")
        for i in range(pg.locator("input[type=password]").count()):
            pg.locator("input[type=password]").nth(i).fill(MDP)
        for c in pg.locator(".wiz input[type=checkbox]:checked").all():
            c.uncheck()
        pg.click(".wiz button[type=submit]")
        pg.wait_for_selector("#mach-ok")
        pg.click("#mach-ok")
        assert pg.evaluate("window.sessionVue").__len__() > 10
        pg.wait_for_selector("#mach-ok", state="detached")
        assert "docker exec" in pg.content() or pg.locator(".wiz").count()
        # session ouverte ailleurs : la page y entre avec son adresse d'origine
        r = cx.request.post(url + "/api/v1/auth/login", data={"username": "chef", "password": MDP}, headers={"X-Requested-With": "essai"})
        assert r.status == 200, r.text()
        pg.goto(url + "/#/fiche/a%20b?o=x")
        pg.reload()
        pg.wait_for_selector("h1:has-text('fiche a b x')")
        assert pg.locator(".sidenav .nav-item.active").get_attribute("data-route") == ""
        routes = pg.locator(".sidenav .nav-item").evaluate_all("l => l.map(x => x.dataset.route)")
        assert "logs" in routes and "system" in routes and routes.index("system") == routes.index("audit") - 1
        assert not {"config", "appbackup", "updates"} & set(routes)
        assert pg.locator(".nav-item[data-route=''] .nav-count").inner_text() == "4"
        pg.goto(url + "/#/system")
        pg.wait_for_selector("h1:has-text('système maison')")
        pg.goto(url + "/#/config")                                        # page non offerte : retour à l'accueil
        pg.wait_for_selector("h1:has-text('accueil')")
        pg.goto(url + "/#/casse")
        pg.wait_for_selector("#main .page >> text=onerror")
        assert pg.locator("#main img").count() == 0 and pg.evaluate("window.fermes") == 1
        pg.goto(url + "/#/logs")
        pg.wait_for_selector("#jo-h")
        pg.fill("#jo-h", "log.exemple.lan")
        pg.click("#jo-syslog button[type=submit]")
        pg.wait_for_selector(".toast")
        assert s.journaux.cfg()["host"] == "log.exemple.lan"
        for r in ("access", "security", "alerts", "audit", "about", "setup"):
            pg.goto(f"{url}/#/{r}")
            pg.wait_for_selector("#main .page h1, #main .page h2")
        # menu utilisateur : anglais
        pg.click("#tb-user")
        pg.click("#menu-user [data-langue-choix=en]")
        pg.wait_for_selector(".nav-item[data-route='']:has-text('Objects')")
        # session fermée côté serveur : écran de connexion, puis retour à la même page
        pg.goto(url + "/#/logs")
        pg.wait_for_selector("#jo-h")
        cx.clear_cookies()
        pg.evaluate("api('/api/v1/access').catch(() => {})")
        pg.wait_for_selector("input[autocomplete=username]")
        assert pg.locator("#jo-h").count() == 0
        pg.fill("input[autocomplete=username]", "chef")
        pg.fill("input[type=password]", MDP)
        pg.click("form button[type=submit]")
        pg.wait_for_selector("#jo-h")
        # téléphone : menu en volet, rien ne déborde
        pg.set_viewport_size({"width": 390, "height": 800})
        pg.wait_for_selector("#sidenav", state="hidden")
        pg.click("#nav-toggle")
        pg.wait_for_selector("#sidenav", state="visible")
        pg.click(".nav-item[data-route='']")
        pg.wait_for_selector("h1:has-text('accueil')")
        pg.wait_for_selector("#sidenav", state="hidden")
        assert pg.evaluate("document.documentElement.scrollWidth") <= 390
        assert erreurs == []
        b.close()


@pytest.mark.parametrize("site", [{"compte_unique": True, "acces": ("comptes", "totp")}], indirect=True)
def test_compte_unique_et_ecran_de_l_appli_dans_l_assistant(site):
    """Profil léger : la page Accès & sécurité se branche en entier, sans ce qui n'a pas de sens pour un seul compte. L'assistant
    Setup montre l'écran de l'appli, pas celui du socle, quand les deux ont la même route."""
    from playwright.sync_api import sync_playwright
    url, s = site
    s.acces.creer_local("chef", MDP, "admin", False)
    s.stock.ecrire("UPDATE socle_comptes SET totp_etat='on', totp_secret='JBSWY3DPEHPK3PXP'")
    from ksocle.admin.acces import totp_a
    with sync_playwright() as p:
        b = p.chromium.launch()
        cx = b.new_context(locale="fr-FR")
        pg = cx.new_page()
        erreurs = []
        pg.on("pageerror", lambda e: erreurs.append(str(e)))
        t = cx.request.post(url + "/api/v1/auth/login", data={"username": "chef", "password": MDP}, headers={"X-Requested-With": "essai"}).json()
        r = cx.request.post(url + "/api/v1/auth/totp", data={"ticket": t["ticket"], "code": totp_a("JBSWY3DPEHPK3PXP", int(time.time()))},
                            headers={"X-Requested-With": "essai"})
        assert r.status == 200, r.text()
        pg.goto(url + "/#/access")
        pg.wait_for_selector("#main .page h1")
        pg.wait_for_selector("#ac-moncompte", state="attached")
        pg.wait_for_load_state("networkidle")
        assert not erreurs
        assert pg.locator("#ac-ajout, [data-reinit], [data-suppr]").count() == 0 and "CLE_PASSERELLE" not in pg.content()
        assert pg.evaluate("SOCLE.ecrans.system.fn === COQ.opts.ecrans.system.fn")
        b.close()


def test_controle_des_failles_resultat_abime(tmp_path, monkeypatch):
    import asyncio

    from ksocle.admin import securite
    s = Socle(Appli("essai", "1.0.0", tmp_path, tmp_path / "essai.sqlite"))
    f = Path(s.securite._f("resultat.json"))
    f.parent.mkdir(parents=True, exist_ok=True)
    vus = []
    monkeypatch.setattr(s.securite, "controler", lambda origine: vus.append(origine))

    async def dormir(_):
        raise asyncio.CancelledError
    monkeypatch.setattr(securite.asyncio, "sleep", dormir)
    for contenu in ('{"verifie": "x"}', '{"verifie": [1]}', '[1]'):
        f.write_text(contenu)
        with pytest.raises(asyncio.CancelledError):
            asyncio.run(s.securite.boucle())
    assert vus == ["planifie"] * 3


def test_destination_locale_sans_hote_sur_une_appliance(site):
    """Une appliance n'a pas d'hôte : ni « monté par l'hôte », ni « Dossier du conteneur »."""
    from playwright.sync_api import sync_playwright
    url, _ = site
    with sync_playwright() as p:
        b = p.chromium.launch()
        pg = b.new_page(locale="fr-FR", bypass_csp=True)          # la CSP refuserait wait_for_function dès sa deuxième lecture
        pg.goto(url)
        pg.wait_for_function("typeof formDestination === 'function' && METHODES")
        textes = pg.evaluate("""() => [true, false].map(a => { METHODES = { ...METHODES, appliance: a };
          const z = document.createElement('div'); formDestination(z, null, false); return z.textContent; })""")
        b.close()
    assert "disque de données de l'appliance" in textes[0] and "hôte)" not in textes[0] and "conteneur" not in textes[0]
    assert "monté par l'hôte" in textes[1]
