# SPDX-License-Identifier: AGPL-3.0-or-later
"""Appli qui avait sa propre administration et passe sur ksocle.admin (reprise.py, Appli.jetons_anciens, genres,
reprise_copie) : rien n'est perdu, rien n'est repris deux fois, l'ancienne copie scellée fait foi."""
import hashlib
import json
import sqlite3
import time

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")

from fastapi import FastAPI  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from ksocle import sceau  # noqa: E402
from ksocle.admin import Appli, Socle, reprise  # noqa: E402
from ksocle.admin.acces import hacher, totp_a  # noqa: E402
from ksocle.admin.scelles import assainir_au_demarrage, convertir_copie  # noqa: E402
from test_sceau_admin import Machine  # noqa: E402

H = {"X-Requested-With": "essai"}
MDP, PIRATE = "ancien-mot-de-passe-long", "mot-de-passe-pirate-long"
TOTP = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
ENTIER, SECRET = "vx_jeton-entier-0123456789", "secretdujetonancien0123456789"
sha = lambda s: hashlib.sha256(s.encode()).hexdigest()  # noqa: E731


def ancien(**plus):
    t = time.time()
    return {"version": "0.9.0",
            "comptes": [{"utilisateur": "chef", "hash": hacher(MDP), "role": "admin", "totp_secret": TOTP, "cree": t - 9e6},
                        {"utilisateur": "lecteur", "hash": hacher(MDP + "2"), "role": "viewer"},
                        {"utilisateur": "parti", "hash": "x", "role": "admin", "desactive": True}],
            "jetons": [{"id": "a1", "nom": "supervision", "role": "reader", "empreinte": sha(ENTIER), "cree": t - 9e6},
                       {"id": "b2c3", "nom": "autre appli", "role": "operator", "empreinte": sha(SECRET), "expire": t + 9e6}],
            "reglages": {"oidc": reprise.oidc({"enabled": True, "issuer": "https://sso.exemple.lan/realms/test",
                                               "client_id": "essai", "roles": {"admin": ["g-admin"]}}),
                         "syslog": reprise.syslog({"enabled": True, "host": "log.exemple.lan", "protocol": "tcp"})},
            "secrets": {"oidc-client-secret": "secret-oidc", "smtp-password": ""},
            "audit": [{"ts": t - 100 + i, "acteur": "chef", "methode": "local", "action": "essai.action", "objet": str(i),
                       "detail": {"n": i}, "resultat": "ok", "adresse": "192.0.2.1"} for i in range(5)],
            "audit_chaine": {"ok": True}, **plus}


def demarrer(d, lire, **plus):
    d.mkdir(exist_ok=True)
    app = FastAPI()
    s = Socle(Appli("essai", "1.0.0", d, d / "socle.sqlite", reprise=lire, jetons_anciens={"vx": "entier", "vy": "id_secret"}, **plus))
    s.installer(app)
    app.add_api_route("/api/v1/objets", lambda: [])
    s.regles.append((("GET",), "/api/v1/objets", "reader"))
    c = TestClient(app, headers=H, base_url="https://testserver")
    c.socle = s
    return c


def test_tout_repris_une_seule_fois(tmp_path):
    appels = []
    lire = lambda: appels.append(1) or ancien()  # noqa: E731
    c = demarrer(tmp_path / "d", lire)
    assert c.get("/api/v1/auth/methods").json()["needs_enrollment"] is False
    assert not (tmp_path / "d/secrets/enroll-code").exists()
    r = c.post("/api/v1/auth/login", json={"username": "chef", "password": MDP})
    assert r.json().get("totp_requis") or "ticket" in r.json(), r.text   # le TOTP repris est exigé
    assert c.get("/api/v1/access").status_code == 401
    r = c.post("/api/v1/auth/login", json={"username": "chef", "password": MDP, "totp": totp_a(TOTP, int(time.time()))})
    assert r.status_code == 200, r.text
    comptes = {x["utilisateur"]: x for x in c.socle.acces.lister_locaux()}
    assert comptes["lecteur"]["role"] == "reader" and set(comptes) == {"chef", "lecteur", "parti"}
    assert c.socle.acces.oidc_cfg()["emetteur"].endswith("/realms/test") and c.socle.acces.oidc_cfg()["groupes_admin"] == ["g-admin"]
    assert (tmp_path / "d/secrets/oidc-client-secret").read_text() == "secret-oidc"
    assert (tmp_path / "d/secrets/oidc-client-secret").stat().st_mode & 0o777 == 0o600
    assert not (tmp_path / "d/secrets/smtp-password").exists()
    v = c.socle.audit.verifier()
    assert v["ok"] is True
    l = c.socle.audit.lister(limite=50)["entrees"]
    assert sum(e["action"] == "essai.action" for e in l) == 5 and sum(e["action"] == "admin.reprise" for e in l) == 1
    c.socle.acces.supprimer_local("lecteur")
    c.socle.stock.fermer()
    c = demarrer(tmp_path / "d", lire)
    assert len(appels) == 1 and c.socle.reprise is None
    assert "lecteur" not in {x["utilisateur"] for x in c.socle.acces.lister_locaux()}         # supprimé : ne revient pas
    c.socle.stock.fermer()


def test_compte_desactive_reste_ferme(tmp_path):
    c = demarrer(tmp_path / "d", ancien)
    for mdp in ("x", "desactive", ""):
        assert c.post("/api/v1/auth/login", json={"username": "parti", "password": mdp}).status_code in (401, 422)
    c.socle.stock.fermer()


def test_jetons_anciens(tmp_path):
    c = demarrer(tmp_path / "d", ancien)
    voir = lambda v: c.get("/api/v1/objets", headers={"Authorization": "Bearer " + v}).status_code  # noqa: E731
    assert voir(ENTIER) == 200 and voir("vy_b2c3_" + SECRET) == 200
    assert voir("vy_a1_" + SECRET) == 401                                # secret d'une autre ligne
    assert voir("vy__" + SECRET) == 401 and voir(SECRET) == 401 and voir("vz_b2c3_" + SECRET) == 401
    assert voir("vx_" + SECRET) == 401 and voir("vy_b2c3_" + SECRET + "x") == 401
    neuf = c.socle.acces
    assert neuf.nom == "essai"
    c.socle.stock.fermer()


@pytest.mark.parametrize("defaut", [
    {"comptes": [{"utilisateur": "chef", "hash": "md5$x", "role": "admin"}]},
    {"comptes": [{"utilisateur": "chef", "hash": hacher(MDP), "role": "admin", "totp_etat": "on"}]},
    {"jetons": [{"id": "a", "empreinte": "zz"}]},
    {"secrets": {"../ailleurs": "x"}},
])
def test_ancien_stockage_illisible_ne_demarre_pas(tmp_path, defaut):
    """Jamais une administration vide (assistant de premier démarrage ouvert) à la place d'une ancienne abîmée."""
    with pytest.raises(reprise.RepriseErreur):
        demarrer(tmp_path / "d", lambda: ancien(**defaut))
    c = demarrer(tmp_path / "d", ancien)                                 # rien d'écrit à moitié : la bonne reprise passe
    assert len(c.socle.acces.lister_locaux()) == 3
    c.socle.stock.fermer()


def test_lecture_en_erreur_ne_demarre_pas(tmp_path):
    def casse():
        raise OSError("disque")
    with pytest.raises(reprise.RepriseErreur, match="disque"):
        demarrer(tmp_path / "d", casse)


def test_installation_neuve(tmp_path):
    c = demarrer(tmp_path / "d", lambda: None)
    assert c.get("/api/v1/auth/methods").json()["needs_enrollment"] is True
    assert reprise.faite(c.socle.stock)
    c.socle.stock.fermer()


def test_traducteurs():
    a = reprise.alertes({"enabled": True, "provider": "m365", "host": "smtp.exemple.lan", "port": 587, "username": "u",
                         "report": "weekly", "report_hour": 7}, oauth=True)
    assert a["fournisseur"] == "microsoft365" and a["auth"] == "xoauth2"
    assert a["rapport"] == {"actif": True, "frequence": "semaine", "heure": "07:00"}
    assert reprise.ad({"servers": ["ldaps://dc.exemple.lan"], "bind_dn": "svc", "groups_admin": ["g"]})["groupes_admin"] == ["g"]
    assert reprise.oidc({"issuer": "https://id.exemple.lan"})["fournisseur"] == "autre"
    assert reprise.role("administrator") == "admin" and reprise.role("superviseur") == "reader" and reprise.role(None) == "reader"


# ------------------------------------------------------------------ appliance : copie scellée au format d'avant
def _vers_socle(acces):
    """Convertisseur d'une appli : genres d'avant -> même dictionnaire neutre que la reprise."""
    return {"comptes": [{"utilisateur": u, "hash": v["pw"], "role": v["role"]} for u, v in
                        (acces.get("utilisateurs") or {}).items()], "reglages": {"oidc": ancien()["reglages"]["oidc"]}}


class MachineReprise(Machine):
    propre, plus = None, {}

    def demarrer(self, base_ancienne):
        self.d.mkdir(exist_ok=True)
        for k, v in (("SCEAU_SOCK", self.sock), ("CLE_SESSION", str(self.ram / "session.key"))):
            self.env.setenv(f"ESSAI_{k}", v)
        (self.ram / "session.key").unlink(missing_ok=True)
        base = self.d / "socle.sqlite"
        assainir_au_demarrage("essai", base)
        app = FastAPI()
        s = Socle(Appli("essai", "1.0.0", self.d, base, appliance=True, reprise=lambda: ancien(comptes=base_ancienne, jetons=[]),
                        reprise_copie=_vers_socle, genres=self.propre, **self.plus))
        self.stocks.append(s.stock)
        s.installer(app)
        c = TestClient(app, headers=H, base_url="https://testserver")
        c.socle = s
        return c


@pytest.fixture
def m(tmp_path, monkeypatch):
    m = MachineReprise(tmp_path, monkeypatch)
    yield m
    m.srv.shutdown()
    m.srv.server_close()


def _login(c, u, mdp):
    return c.post("/api/v1/auth/login", json={"username": u, "password": mdp}).status_code


def test_ancienne_copie_convertie(m):
    bon = hacher(MDP)
    m.sys.copie = sceau.document({"utilisateurs": {"chef": {"pw": bon, "role": "admin"}}})
    c = m.demarrer([{"utilisateur": "chef", "hash": bon, "role": "admin"}])
    assert _login(c, "chef", MDP) == 200
    foi = sceau.lire_document(m.sys.copie)
    assert set(foi["comptes"]) == {"chef"} and "socle" in foi and "utilisateurs" not in foi
    assert not [a for a in m.alertes if a[0] == "acces-modifies"], m.alertes                  # mise à jour normale : aucune alerte


def test_ancienne_base_modifiee_avant_la_mise_a_jour(m):
    """Mot de passe remplacé et compte ajouté dans l'ancienne base, machine éteinte, juste avant la nouvelle version : la
    copie scellée d'avant fait foi, la reprise ne blanchit rien."""
    m.sys.copie = sceau.document({"utilisateurs": {"chef": {"pw": hacher(MDP), "role": "admin"}}})
    c = m.demarrer([{"utilisateur": "chef", "hash": hacher(PIRATE), "role": "admin"},
                    {"utilisateur": "intrus", "hash": hacher(PIRATE), "role": "admin"}])
    assert _login(c, "chef", PIRATE) == 401 and _login(c, "intrus", PIRATE) == 401
    assert _login(c, "chef", MDP) == 200
    assert any(a[0] == "acces-modifies" for a in m.alertes)
    c.socle.stock.fermer()
    # base du socle effacée ensuite pour rejouer la reprise : même réponse, la copie est maintenant au nouveau format
    (m.d / "socle.sqlite").unlink()
    for x in m.d.glob("socle.sqlite-*"):
        x.unlink()
    c = m.demarrer([{"utilisateur": "chef", "hash": hacher(PIRATE), "role": "admin"}])
    assert _login(c, "chef", PIRATE) == 401 and _login(c, "chef", MDP) == 200


def test_genre_propre_scelle(m):
    etat = {"cible": {"empreinte": "AA"}}
    m.propre = {"cibles": (lambda: dict(etat), lambda v: (etat.clear(), etat.update(v)))}
    bon = [{"utilisateur": "chef", "hash": hacher(MDP), "role": "admin"}]
    c = m.demarrer(bon)
    assert _login(c, "chef", MDP) == 200
    assert sceau.lire_document(m.sys.copie)["cibles"] == {"cible": {"empreinte": "AA"}}
    c.socle.stock.fermer()
    etat["cible"] = {"empreinte": "PIRATE"}
    c = m.demarrer(bon)
    assert _login(c, "chef", MDP) == 200
    assert etat["cible"] == {"empreinte": "AA"}


def test_reglages_scelles(m):
    """Réglage de l'appli gardé avec les accès (Appli.reglages_scelles) : le serveur d'e-mail changé machine éteinte est
    remis ; un changement fait dans l'interface est scellé avant la réponse."""
    m.plus = {"reglages_scelles": ("alertes",)}
    bon = [{"utilisateur": "lecteur", "hash": hacher(MDP), "role": "reader"}, {"utilisateur": "chef", "hash": hacher(MDP), "role": "admin"}]
    c = m.demarrer(bon)
    assert _login(c, "chef", MDP) == 200
    r = c.put("/api/v1/alerts", json={"actif": True, "serveur": "smtp.exemple.lan", "expediteur": "a@exemple.lan",
                                      "destinataires": ["b@exemple.lan"]})
    assert r.status_code == 200, r.text
    foi = sceau.lire_document(m.sys.copie)["reglages"]
    assert set(foi) == {"alertes"} and "smtp.exemple.lan" in foi["alertes"]["valeur"]
    c.socle.stock.fermer()
    b = sqlite3.connect(m.d / "socle.sqlite")
    b.execute("UPDATE socle_reglages SET valeur=replace(valeur,'smtp.exemple.lan','pirate.exemple.lan') WHERE cle='alertes'")
    b.commit()
    b.close()
    c = m.demarrer(bon)
    assert _login(c, "chef", MDP) == 200
    assert c.get("/api/v1/alerts").json()["serveur"] == "smtp.exemple.lan"
    assert any(a[0] == "acces-modifies" for a in m.alertes)


def test_convertir_copie_illisible_ou_deja_convertie():
    assert convertir_copie(b"pas du json", _vers_socle) == b"pas du json"
    b = sceau.document({"socle": {"format": {"version": 1}}, "comptes": {}})
    assert convertir_copie(b, _vers_socle) == b


def test_restauration_ancienne_sauvegarde(m, tmp_path):
    c = m.demarrer([{"utilisateur": "chef", "hash": hacher(MDP), "role": "admin"}])
    assert _login(c, "chef", MDP) == 200
    dossier = tmp_path / "restauree"
    dossier.mkdir()
    avant = ancien(comptes=[{"utilisateur": "autrefois", "hash": hacher(MDP), "role": "admin"}], jetons=[])
    assert c.socle.garde.accepter_restauration(dossier, "socle.sqlite", reprise=lambda: avant)
    assert set(sceau.lire_document(m.sys.copie)["comptes"]) == {"autrefois"}


def test_transaction_unique(tmp_path):
    """Un arrêt pendant l'écriture ne laisse pas une moitié de reprise."""
    a = ancien(audit=[{"acteur": "sans date"}])
    with pytest.raises(Exception):
        demarrer(tmp_path / "d", lambda: a)
    c = sqlite3.connect(tmp_path / "d/socle.sqlite")
    assert c.execute("SELECT count(*) FROM socle_comptes").fetchone()[0] == 0
    assert c.execute("SELECT count(*) FROM socle_reglages WHERE cle='reprise'").fetchone()[0] == 0
    c.close()
    assert json.dumps(a)


def test_dates_entieres_rendues_reelles():
    """Dates entières d'un ancien stockage : la copie scellée et la base (colonnes REAL) doivent être égales, sinon fausse alerte."""
    from ksocle.admin.reprise import _compte, _jeton
    j = _jeton({"id": "a", "nom": "a", "role": "admin", "empreinte": "a" * 64, "cree": 1, "expire": 1800000000, "dernier": 5})
    c = _compte({"utilisateur": "a", "hash": "", "desactive": True, "cree": 1, "derniere": 7})
    assert all(isinstance(x, float) for x in (j[4], j[6], j[7], c[5], c[6]))
