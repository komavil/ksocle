# SPDX-License-Identifier: AGPL-3.0-or-later
"""Appli.pages, compte_unique, étapes propres de l'assistant, page Journaux, rapport du lundi."""
import io
import json
import logging
import socket
import tarfile
import threading
import time

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")

from fastapi import FastAPI  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from ksocle.admin import PAGES_DEFAUT, Appli, Socle  # noqa: E402

MDP = "un-long-mot-de-passe"
CLE = {"X-Essai-Cle": "cle-test"}
H = {"X-Requested-With": "essai", **CLE}


def client(tmp_path, **plus):
    app = FastAPI()
    s = Socle(Appli("essai", "1.0.0", tmp_path / "d", tmp_path / "d/essai.sqlite", cle_passerelle="cle-test",
                    reauth_passerelle=True, **plus))
    s.installer(app)
    c = TestClient(app, headers=H)
    c.socle = s
    return c


def test_pages_par_defaut_inchangees(tmp_path):
    c = client(tmp_path)
    assert c.get("/api/v1/auth/methods").json()["pages"] == list(PAGES_DEFAUT) and "logs" not in PAGES_DEFAUT
    assert c.get("/api/v1/logs/syslog").status_code == 404
    assert c.get("/api/v1/setup/status").json()["steps"][-2:] == ["backup", "done"]


def test_page_non_prise_sans_route(tmp_path):
    c = client(tmp_path, pages=("setup", "security", "alerts", "audit", "about", "logs"), etapes_installation=("machine",))
    for p in ("/api/v1/config", "/api/v1/appbackup", "/api/v1/updates", "/api/v1/system"):
        assert c.get(p).status_code == 404, p
    assert c.socle.sauvegarde is None
    assert c.get("/api/v1/access").status_code == 200 and c.get("/api/v1/alerts").status_code == 200   # accès : toujours
    st = c.get("/api/v1/setup/status").json()
    assert "machine" in st["steps"] and "backup" not in st["steps"] and st["steps"].index("machine") > st["steps"].index("totp")
    assert c.get("/api/v1/setup/progress").status_code == 200


def test_page_inconnue():
    with pytest.raises(ValueError, match="pages"):
        Appli("essai", "1", "/x", "/x/b", pages=("acces",))


def test_compte_unique(tmp_path):
    c = client(tmp_path, compte_unique=True, acces=("comptes", "totp"))
    corps = lambda u, r: {"username": u, "password": MDP, "confirmation": MDP, "role": r, "totp": False}  # noqa: E731
    assert c.post("/api/v1/access/local", json=corps("chef", "admin")).status_code == 200
    r = c.post("/api/v1/access/local", json=corps("second", "admin"))
    assert r.status_code == 409 and r.json()["key"] == "compte.unique"
    assert c.get("/api/v1/access").json()["compte_unique"] is True


def test_mot_de_passe_suivi(tmp_path):
    vus = []
    c = client(tmp_path)
    c.socle.acces.ecouteurs_mdp += [lambda *a: 1 / 0, lambda *a: vus.append(a)]      # un écouteur en panne ne gêne pas
    assert c.post("/api/v1/access/local", json={"username": "chef", "password": MDP, "confirmation": MDP, "role": "admin",
                                                "totp": False}).status_code == 200
    assert vus == [("chef", MDP, "admin")]


def test_jetons_permis_ne_sortent_que_leur_chemin(tmp_path):
    s = client(tmp_path).socle
    assert s.humain_requis("PUT", "/api/v1/alerts") and s.humain_requis("GET", "/api/v1/logs/bundle")
    s.jetons_permis.append((("GET",), "/api/v1/logs/bundle", True))
    assert not s.humain_requis("GET", "/api/v1/logs/bundle")
    assert s.humain_requis("PUT", "/api/v1/logs/syslog") and s.humain_requis("PUT", "/api/v1/alerts")
    s.humains.append((None, "/api/v1/logs/bundle", True))                 # la règle de l'appli l'emporte
    assert s.humain_requis("GET", "/api/v1/logs/bundle")


# ------------------------------------------------------------------ journaux
def test_syslog_tcp_et_paquet(tmp_path):
    srv = socket.create_server(("127.0.0.1", 0))
    recu, port = bytearray(), srv.getsockname()[1]

    def lire():
        while True:
            try:
                s, _ = srv.accept()
            except OSError:
                return
            with s:
                while b := s.recv(4096):
                    recu.extend(b)
    threading.Thread(target=lire, daemon=True).start()
    c = client(tmp_path, pages=("logs", "audit"))
    racine = logging.getLogger("essai-journaux")
    racine.setLevel(logging.INFO)
    c.socle.journaux.demarrer(racine)
    c.socle.journaux.paquet_supplement = lambda: {"etat.json": "{}"}
    for faux in ({"host": "a b"}, {"port": 0}, {"port": True}, {"protocol": "http"}, {"ca_pem": "x"}, {"enabled": "oui"},
                 {"enabled": True, "host": ""}):
        assert c.put("/api/v1/logs/syslog", json=faux).status_code == 422, faux
    r = c.put("/api/v1/logs/syslog", json={"enabled": True, "host": "127.0.0.1", "port": port, "protocol": "tcp"})
    assert r.status_code == 200 and r.json()["config"]["port"] == port, r.text
    racine.warning("ligne\nforgée")
    assert c.post("/api/v1/logs/syslog/test").status_code == 200
    fin = time.time() + 10
    while time.time() < fin and not (b"ligne forg" in recu and b"logs.syslog" in recu and b"test message" in recu):
        threading.Event().wait(0.02)
    assert b"ligne forg" in recu and b"logs.syslog" in recu and b"test message" in recu
    n, _, reste = bytes(recu).partition(b" ")
    assert reste[:int(n)].startswith(b"<") and b" essai " in reste[:int(n)]            # trames comptées (RFC 6587)
    r = c.get("/api/v1/logs/bundle")
    with tarfile.open(fileobj=io.BytesIO(r.content)) as t:
        noms = {x.name.split("/")[1]: t.extractfile(x).read() for x in t}
    assert set(noms) == {"version.txt", "service.log", "audit.json", "audit-verification.json", "etat.json"}
    assert json.loads(noms["audit-verification.json"])["ok"] is True
    srv.close()
    c.put("/api/v1/logs/syslog", json={"enabled": False})


def test_syslog_muet_ne_bloque_pas(tmp_path):
    c = client(tmp_path, pages=("logs",))
    s = c.socle.journaux.syslog
    s.cfg = {**s.cfg, "enabled": True, "host": "192.0.2.1"}              # aucun fil : la file se remplit et reste bornée
    t0 = time.monotonic()
    for i in range(5000):
        s.envoyer(6, "x", str(i))
    assert time.monotonic() - t0 < 2 and len(s._file) == 2000 and s.perdus == 3000


def test_journaux_reserves_a_l_administrateur(tmp_path):
    c = client(tmp_path, pages=("logs",))
    j = c.post("/api/v1/access/tokens", json={"name": "sonde", "role": "admin", "days": 30}).json()["valeur"]
    c.headers.pop("X-Essai-Cle")
    a = {"Authorization": "Bearer " + j}
    assert c.get("/api/v1/logs/syslog", headers=a).status_code == 200
    assert c.get("/api/v1/logs/bundle", headers=a).status_code == 403
    assert c.put("/api/v1/logs/syslog", json={"port": 1}, headers=a).status_code == 403
    assert c.get("/api/v1/logs/syslog").status_code == 401


def test_rapport_hebdomadaire(tmp_path):
    c = client(tmp_path)
    r = c.put("/api/v1/alerts", json={"rapport": {"actif": False, "frequence": "semaine", "heure": "07:30"}})
    assert r.status_code == 200 and r.json()["rapport"]["frequence"] == "semaine"
    assert c.put("/api/v1/alerts", json={"rapport": {"frequence": "mois"}}).status_code == 422


def test_rapport_du_lundi_seulement(tmp_path, monkeypatch):
    from datetime import datetime

    from ksocle.admin import alertes
    a = client(tmp_path).socle.alertes
    envoyes = []
    a.rapport_texte = lambda langue: ("sujet", "texte")
    monkeypatch.setattr(a, "envoyer", lambda *x: envoyes.append(x))
    c = {"actif": True, "langue": "fr", "rapport": {"actif": True, "frequence": "semaine", "heure": "08:00"}}
    for jour, attendu in ((6, 0), (7, 1), (7, 1), (8, 1), (14, 2)):          # 2026-12-07 et 14 : lundis
        monkeypatch.setattr(alertes, "datetime", type("D", (), {"now": staticmethod(lambda j=jour: datetime(2026, 12, j, 9))}))
        a._rapport(c)
        assert len(envoyes) == attendu, jour


def test_methodes_supplement(tmp_path):
    """Clés publiques propres à l'appli dans /auth/methods, sans pouvoir remplacer celles du socle."""
    c = client(tmp_path)
    c.socle.methodes_supplement = lambda: {"langue": "fr", "version": "9.9.9"}
    r = c.get("/api/v1/auth/methods").json()
    assert r["langue"] == "fr" and r["version"] == c.socle.appli.version


def test_gestes_qui_ouvrent_un_acces_confirmes(tmp_path):
    """Appli.confirmer_acces : OIDC, AD, comptes, TOTP réinitialisé et jeton admin exigent une preuve ; elle n'est ni
    enregistrée ni inscrite au journal. Sans le réglage : comportement d'avant."""
    from ksocle.admin.acces import hacher
    c = client(tmp_path, confirmer_acces=True)
    c.socle.stock.ecrire("INSERT INTO socle_comptes (utilisateur, hash, role, totp_etat, cree, origine) VALUES "
                         "('chef', ?, 'admin', 'off', 0, 'web')", (hacher(MDP),))
    c.headers.pop("X-Essai-Cle")
    assert c.post("/api/v1/auth/login", json={"username": "chef", "password": MDP}).status_code == 200
    nouveau = {"username": "autre", "password": MDP + "2", "role": "admin"}
    gestes = [("POST", "/api/v1/access/local", nouveau), ("PATCH", "/api/v1/access/local/autre", {"role": "operator"}),
              ("POST", "/api/v1/access/local/autre/totp/reset", {}), ("PUT", "/api/v1/access/oidc", {"actif": False}),
              ("PUT", "/api/v1/access/ad", {"actif": False}), ("POST", "/api/v1/access/tokens", {"name": "t", "role": "admin"})]
    for m, p, d in gestes:
        r = c.request(m, p, json=d)
        assert r.status_code == 401 and r.json()["key"] == "auth.reauth", p
        if d is nouveau:                                                       # mot de passe du nouveau compte : refusé
            assert c.request(m, p, json={**d, "reauth_password": MDP + "2"}).status_code == 401
        r = c.request(m, p, json={**d, "reauth_password": MDP})
        assert r.status_code == 200, (p, r.text)
    assert c.post("/api/v1/access/tokens", json={"name": "l", "role": "reader"}).status_code == 200      # lecture : libre
    assert c.post("/api/v1/access/tokens", json={"name": "o", "role": "operator"}).status_code == 401      # agit : preuve
    assert c.request("PATCH", "/api/v1/access/local/autre", json={"role": "reader"}).status_code == 200  # rôle retiré : libre
    assert MDP not in json.dumps(c.socle.audit.lister("", 500))
