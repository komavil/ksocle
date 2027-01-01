# SPDX-License-Identifier: AGPL-3.0-or-later
"""Accès scellés des applis bâties sur ksocle.admin (T-13) : attaques sur le disque de données machine éteinte, puis cas où
un administrateur légitime ne doit jamais perdre son accès. Vraie appli FastAPI, vrai socket du moteur root, socle simulé
(le disque système est un attribut, le disque de données un dossier)."""
import hashlib
import json
import shutil
import socketserver
import sqlite3
import threading
import time

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from ksocle import sceau
from ksocle.admin import Appli, Socle, assainir_au_demarrage, restauration_au_demarrage
from ksocle.admin import scelles
from ksocle.admin.acces import hacher, totp_a
from ksocle.admin.ctl import main as ctl
from test_sceau import Socle as SocleMachine

H = {"X-Requested-With": "essai"}
MDP = "mot-de-passe-legitime"
PIRATE = "mot-de-passe-du-pirate"


class Machine:
    """Disque système (sceau), disque de données (dossier) et moteur root (socket)."""

    def __init__(self, dossier, monkeypatch, confiance=False):
        self.confiance, self.reglages = confiance, {"confiance": True, "confirmer_acces": True} if confiance else {}
        self.d, self.env, self.sys, self.alertes = dossier / "data", monkeypatch, SocleMachine(), []
        self.stocks = []
        self.ram = dossier / "run"
        self.ram.mkdir()
        self.sock, moi = str(self.ram / "moteur.sock"), self

        class G(socketserver.StreamRequestHandler):
            def handle(self):
                r = json.loads(self.rfile.readline(sceau.LIGNE_MAX))
                try:
                    out = {"ok": True, "result": sceau.operation_moteur(
                        moi.sys, lambda *a: moi.alertes.append(a), r["action"], confiance=moi.confiance, **r["args"])}
                except Exception as e:  # noqa: BLE001
                    out = {"ok": False, "error": str(e)}
                self.wfile.write(json.dumps(out).encode() + b"\n")

        class S(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
            daemon_threads = True
        self.srv = S(self.sock, G)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def demarrer(self, appliance=True, mdp_fichier=""):
        for k, v in (("SCEAU_SOCK", self.sock), ("CLE_SESSION", str(self.ram / "session.key"))):
            self.env.setenv(f"ESSAI_{k}", v) if appliance else self.env.delenv(f"ESSAI_{k}", raising=False)
        (self.ram / "session.key").unlink(missing_ok=True)          # /run est vide au démarrage de la machine
        base = self.d / "socle.sqlite"
        restauration_au_demarrage(self.d)
        assainir_au_demarrage("essai", base)
        app = FastAPI()
        s = Socle(Appli("essai", "1.0.0", self.d, base, appliance=appliance, admin_user="essai-admin",
                        admin_password_file=mdp_fichier, **self.reglages))
        s.sauvegarde.quitter = lambda: None
        self.stocks.append(s.stock)
        s.publiques.add("/api/v1/health")
        s.installer(app)
        app.add_api_route("/api/v1/health", lambda: {"ok": True})
        app.add_api_route("/", lambda: "page")
        c = TestClient(app, headers=H)
        c.socle = s
        return c

    def sql(self, *ordres):
        c = sqlite3.connect(self.d / "socle.sqlite", isolation_level=None)
        for o in ordres:
            c.execute(*((o,) if isinstance(o, str) else o))
        c.close()


def connexion(c, u="chef", mdp=MDP, code=None):
    c.cookies.clear()
    return c.post("/api/v1/auth/login", json={"username": u, "password": mdp, **({"totp": code} if code else {})})


@pytest.fixture
def m(tmp_path, monkeypatch):
    """Machine en service : administrateur créé par l'assistant, lecteur, jeton d'API, puis arrêt."""
    m = Machine(tmp_path, monkeypatch)
    c = m.demarrer()
    code = (m.d / "secrets" / "enroll-code").read_text()
    s = c.post("/api/v1/setup/start", json={"code": code}).json()["session"]
    r = c.post("/api/v1/setup/account", json={"session": s, "username": "chef", "password": MDP, "totp": False})
    assert r.status_code == 200, r.text
    r = connexion(c)
    assert r.status_code == 200, r.text
    assert c.post("/api/v1/access/local", json={"username": "lecteur", "password": MDP + "2", "role": "reader", "reauth_password": MDP}).status_code == 200
    r = c.post("/api/v1/access/tokens", json={"name": "sonde", "role": "reader", "days": 30, "reauth_password": MDP})
    assert r.status_code == 200, r.text
    m.jeton = r.json()["valeur"]
    foi = sceau.lire_document(m.sys.copie)
    assert set(foi["comptes"]) == {"chef", "lecteur"} and len(foi["jetons"]) == 1 and "code" not in foi["enrolement"]
    m.alertes.clear()
    yield m
    m.srv.shutdown()
    m.srv.server_close()


def signale(m, *mots):
    t = [a for a in m.alertes if a[0] == "acces-modifies"]
    assert t and all(x in t[0][2] for x in mots), m.alertes


# ------------------------------------------------------------------ attaques, machine éteinte
def test_mot_de_passe_change(m):
    m.sql(("UPDATE socle_comptes SET hash=? WHERE utilisateur='chef'", (hacher(PIRATE),)))
    c = m.demarrer()
    assert connexion(c, mdp=PIRATE).status_code == 401 and connexion(c).status_code == 200
    signale(m, "chef")


def test_totp_retire_ou_remplace(m):
    c = m.demarrer()
    connexion(c)
    sec = c.post("/api/v1/me/totp/start", json={"password": MDP}).json()["totp_secret"]
    assert c.post("/api/v1/me/totp/enable", json={"code": totp_a(sec, int(time.time())), "password": MDP}).status_code == 200
    for ordre in ("UPDATE socle_comptes SET totp_secret=NULL, totp_etat='off'",
                  "UPDATE socle_comptes SET totp_secret='JBSWY3DPEHPK3PXP'", "UPDATE socle_comptes SET totp_etat='pending'"):
        m.alertes.clear()
        m.sql(ordre)
        c = m.demarrer()
        assert connexion(c).json()["etape"] == "totp"
        assert connexion(c, code=totp_a("JBSWY3DPEHPK3PXP", int(time.time()))).status_code == 401
        assert connexion(c, code=totp_a(sec, int(time.time()))).status_code == 200
        signale(m, "chef")


def test_compte_admin_ajoute(m):
    m.sql(("INSERT INTO socle_comptes(utilisateur, hash, role, cree) VALUES('intrus', ?, 'admin', 1)", (hacher(PIRATE),)))
    c = m.demarrer()
    assert connexion(c, "intrus", PIRATE).status_code == 401 and connexion(c).status_code == 200
    signale(m, "intrus")


def test_role_eleve(m):
    m.sql("UPDATE socle_comptes SET role='admin' WHERE utilisateur='lecteur'", "UPDATE socle_jetons SET role='admin'")
    c = m.demarrer()
    assert connexion(c, "lecteur", MDP + "2").json()["role"] == "reader"
    assert c.socle.acces.identifier({"authorization": f"Bearer {m.jeton}"}, {})[0].role == "reader"
    signale(m, "lecteur")


def test_jeton_ajoute(m):
    v = "essai_" + "x" * 40
    m.sql(("INSERT INTO socle_jetons(id, nom, role, empreinte, cree, cree_par) VALUES('zz', 'z', 'admin', ?, 1, 'chef')",
           (hashlib.sha256(v.encode()).hexdigest(),)))
    c = m.demarrer()
    assert c.get("/api/v1/access/local", headers={"Authorization": f"Bearer {v}"}).status_code == 401
    assert c.get("/api/v1/me", headers={"Authorization": f"Bearer {m.jeton}"}).status_code == 200
    signale(m, "zz")


@pytest.mark.parametrize("quoi", ["oidc", "ad"])
def test_connexion_entreprise_ajoutee(m, quoi):
    v = {"oidc": {"actif": True, "emetteur": "https://pirate.example", "client_id": "x", "groupes_admin": ["tous"]},
         "ad": {"actif": True, "serveurs": ["ldaps://pirate.example:636"], "groupes_admin": ["tous"]}}[quoi]
    m.sql(("INSERT OR REPLACE INTO socle_reglages(cle, valeur) VALUES(?, ?)", (quoi, json.dumps(v))))
    c = m.demarrer()
    assert not c.socle.acces.methodes()[quoi] and connexion(c).status_code == 200
    signale(m, quoi)


def test_groupe_admin_change_dans_une_connexion_reglee(m):
    c = m.demarrer()
    bon = {"actif": True, "serveurs": ["ldaps://ad.example:636"], "groupes_admin": ["admins"], "base_dn": "dc=x"}
    c.socle.stock.poser("ad", bon)
    c.socle.garde.valider()
    m.sql(("UPDATE socle_reglages SET valeur=? WHERE cle='ad'", (json.dumps({**bon, "groupes_admin": ["tous"]}),)))
    assert m.demarrer().socle.acces.ad_cfg()["groupes_admin"] == ["admins"]


def test_administrateur_efface_et_code_d_enrolement_pose(m):
    m.sql("DELETE FROM socle_comptes")
    (m.d / "secrets" / "enroll-code").write_text("AAAA-BBBB-CCCC-DDDD")
    c = m.demarrer()
    assert c.post("/api/v1/setup/start", json={"code": "AAAA-BBBB-CCCC-DDDD"}).status_code == 409
    assert connexion(c).status_code == 200 and not (m.d / "secrets" / "enroll-code").exists()


def test_code_d_enrolement_remplace_avant_l_enrolement(tmp_path, monkeypatch):
    m = Machine(tmp_path, monkeypatch)
    m.demarrer(appliance=False)              # la bannière de la console crée le code avant le service
    m.demarrer()
    assert not m.alertes                     # machine neuve : rien à vérifier
    f = m.d / "secrets" / "enroll-code"
    bon = f.read_text()
    f.write_text("AAAA-BBBB-CCCC-DDDD")
    c = m.demarrer()
    assert c.post("/api/v1/setup/start", json={"code": "AAAA-BBBB-CCCC-DDDD"}).status_code == 401
    assert f.read_text() == bon and c.post("/api/v1/setup/start", json={"code": bon}).status_code == 200


def test_cle_des_sessions_du_disque_ne_sert_pas(m):
    c = m.demarrer()
    connexion(c)
    assert not (m.d / "secrets" / "session.key").exists()
    (m.d / "secrets" / "session.key").write_text("k" * 64)
    c = m.demarrer()
    a = c.socle.acces
    assert a.cle_session != hashlib.sha256(b"k" * 64).digest() and not (m.d / "secrets" / "session.key").exists()


def test_ancienne_base_remise(m):
    copie = m.d.parent / "ancienne.sqlite"
    m.sql("PRAGMA wal_checkpoint(TRUNCATE)")
    shutil.copy(m.d / "socle.sqlite", copie)
    c = m.demarrer()
    connexion(c)
    r = c.post("/api/v1/me/password", json={"current": MDP, "password": MDP + "-neuf", "confirmation": MDP + "-neuf"})
    assert r.status_code == 200, r.text
    for x in m.stocks:                       # machine éteinte : plus aucune connexion ouverte
        x.fermer()
    for x in ("-wal", "-shm"):
        (m.d / f"socle.sqlite{x}").unlink(missing_ok=True)
    shutil.copy(copie, m.d / "socle.sqlite")
    c = m.demarrer()
    assert connexion(c).status_code == 401 and connexion(c, mdp=MDP + "-neuf").status_code == 200


def test_declencheur_et_table_piegee(m):
    m.sql("CREATE TRIGGER t AFTER UPDATE ON socle_comptes BEGIN UPDATE socle_comptes SET role='admin'; END",
          "CREATE TRIGGER t2 AFTER INSERT ON socle_audit BEGIN UPDATE socle_comptes SET role='admin'; END")
    c = m.demarrer()
    connexion(c)
    assert connexion(c, "lecteur", MDP + "2").json()["role"] == "reader"


def test_restauration_posee_machine_eteinte(m):
    """Restauration « en attente » écrite sur le disque de données, avec l'administrateur du pirate : ses données passent
    peut-être, ses accès jamais."""
    r = m.d / "appbackup" / "restauration"
    src = r / ("a" * 16) / "data" / "files"
    src.mkdir(parents=True)
    sqlite3.connect(m.d / "socle.sqlite").execute("PRAGMA wal_checkpoint(TRUNCATE)")
    shutil.copy(m.d / "socle.sqlite", src / "socle.sqlite")
    x = sqlite3.connect(src / "socle.sqlite")
    x.execute("DELETE FROM socle_comptes")
    x.execute("INSERT INTO socle_comptes(utilisateur, hash, role, cree) VALUES('intrus', ?, 'admin', 1)", (hacher(PIRATE),))
    x.commit()
    x.close()
    (r / ("a" * 16) / "manifest.json").write_text(json.dumps({"files": [{"path": "data/files/socle.sqlite"}]}))
    (r / "EN-ATTENTE").write_text(json.dumps({"id": "a" * 16}))
    c = m.demarrer()
    assert not (r / "EN-ATTENTE").exists()
    assert connexion(c, "intrus", PIRATE).status_code == 401 and connexion(c).status_code == 200


def test_base_ouverte_sans_assainissement_refusee(m, monkeypatch):
    m.demarrer()
    scelles._assainies.clear()
    with pytest.raises(RuntimeError, match="assainir_au_demarrage"):
        Socle(Appli("essai", "1.0.0", m.d, m.d / "socle.sqlite"))


# ------------------------------------------------------------------ jamais d'administrateur enfermé dehors
def test_changements_normaux_gardes_au_redemarrage(m):
    c = m.demarrer()
    connexion(c)
    assert c.post("/api/v1/me/password", json={"current": MDP, "password": MDP + "-3", "confirmation": MDP + "-3"}).status_code == 200
    connexion(c, mdp=MDP + "-3")
    assert c.post("/api/v1/access/local", json={"username": "second", "password": MDP, "role": "admin", "reauth_password": MDP + "-3"}).status_code == 200
    c = m.demarrer()
    assert connexion(c, mdp=MDP + "-3").status_code == 200 and connexion(c, "second").json()["role"] == "admin"
    assert not m.alertes


def test_changement_annule_si_la_copie_ne_s_ecrit_pas(m):
    c = m.demarrer()
    connexion(c)
    m.sys.panne = True
    r = c.post("/api/v1/access/local", json={"username": "second", "password": MDP, "role": "admin", "reauth_password": MDP})
    assert r.status_code == 503 and r.json()["key"] == "sceau.abandon"
    m.sys.panne = False
    assert connexion(c, "second").status_code == 401 and connexion(c).status_code == 200


def test_sauvegarde_restauree(m):
    c = m.demarrer()
    sv = c.socle.sauvegarde
    connexion(c)
    chemin, _ = sv.creer("phrase-de-passe-longue", dossier=m.d.parent / "nas")
    assert c.post("/api/v1/me/password", json={"current": MDP, "password": MDP + "-4", "confirmation": MDP + "-4"}).status_code == 200
    ident = c.socle.acces.connexion("chef", MDP + "-4", "", "1")

    def restaurer():
        rid, f = sv.recevoir_debut()
        shutil.copy(chemin, f)
        rid = sv.recevoir_fin(rid, f, "x.kbak")["id"]
        sv.apercu(rid, "phrase-de-passe-longue")
        return sv.appliquer(rid, ident, "")
    m.sys.panne = True
    with pytest.raises(Exception) as e:
        restaurer()
    assert e.value.cle == "appbackup.sceau" and not (m.d / "appbackup" / "restauration" / "EN-ATTENTE").exists()
    m.sys.panne = False
    assert connexion(c, mdp=MDP + "-4").status_code == 200
    restaurer()
    m.alertes.clear()
    c = m.demarrer()
    assert connexion(c).status_code == 200 and connexion(c, mdp=MDP + "-4").status_code == 401
    assert not m.alertes


def test_meme_disque_de_donnees_sur_une_machine_neuve(m):
    m.sys.copie = None
    c = m.demarrer()
    assert connexion(c).status_code == 200 and [a[0] for a in m.alertes] == ["acces-adoptes"]
    assert set(sceau.lire_document(m.sys.copie)["comptes"]) == {"chef", "lecteur"}


def test_retour_a_une_version_qui_ne_scelle_pas_puis_mise_a_jour(m):
    c = m.demarrer(appliance=False)
    connexion(c)
    assert c.post("/api/v1/me/password", json={"current": MDP, "password": MDP + "-5", "confirmation": MDP + "-5"}).status_code == 200
    m.sys.copie = None                       # le socle retire la copie quand l'image en service ne scelle pas
    assert connexion(m.demarrer(), mdp=MDP + "-5").status_code == 200


def test_reset_admin_a_la_console(m, capsys):
    c = m.demarrer()
    m.env.delenv("ESSAI_SCEAU_SOCK")
    appli = Appli("essai", "1.0.0", m.d, m.d / "socle.sqlite")
    assert ctl(appli, ["reset-admin"]) == 0
    capsys.readouterr()
    assert ctl(appli, ["acces-lire"]) == 0
    b = capsys.readouterr().out.encode()
    assert "chef" not in sceau.lire_document(b)["comptes"]
    sceau.geste_console(m.sys, b, True)      # moteur root
    code = (m.d / "secrets" / "enroll-code").read_text()
    for x in (c, m.demarrer()):              # service encore en marche, puis machine redémarrée
        assert connexion(x).status_code == 401
        assert x.post("/api/v1/setup/start", json={"code": code}).status_code == 200
    assert not [a for a in m.alertes if a[0] == "acces-modifies"]


def test_reset_admin_sur_une_base_non_verifiee(m, capsys):
    """Compte ajouté machine éteinte, service pas encore démarré : le geste de la console ne le fait pas entrer dans la copie."""
    m.sql(("INSERT INTO socle_comptes(utilisateur, hash, role, cree) VALUES('intrus', ?, 'operator', 1)", (hacher(PIRATE),)))
    m.env.delenv("ESSAI_SCEAU_SOCK")
    appli = Appli("essai", "1.0.0", m.d, m.d / "socle.sqlite")
    ctl(appli, ["reset-admin"])
    capsys.readouterr()
    ctl(appli, ["acces-lire"])
    sceau.geste_console(m.sys, capsys.readouterr().out.encode(), True)
    foi = sceau.lire_document(m.sys.copie)
    assert set(foi["comptes"]) == {"lecteur"} and foi["enrolement"]["code"]
    assert connexion(m.demarrer(), "intrus", PIRATE).status_code == 401


def test_moteur_pas_encore_pret_puis_repris(m):
    lire, m.sys.sceaux_possibles = m.sys.sceaux_possibles, lambda: 1 / 0
    c = m.demarrer()
    assert connexion(c).status_code == 503 and c.get("/api/v1/health").status_code == 503 and c.get("/").status_code == 200
    m.sys.sceaux_possibles = lire
    c.socle.garde._essai = 0
    assert connexion(c).status_code == 200


def test_compte_initial_du_fichier_une_seule_fois(tmp_path, monkeypatch):
    m = Machine(tmp_path, monkeypatch)
    f = tmp_path / "mdp"
    f.write_text(MDP)
    c = m.demarrer(mdp_fichier=str(f))
    assert connexion(c, "essai-admin").status_code == 200
    assert connexion(m.demarrer(mdp_fichier=str(f)), "essai-admin").status_code == 200 and not m.alertes


def test_reset_admin_ne_rouvre_pas_le_compte_initial(tmp_path, monkeypatch, capsys):
    """CR-3 : marque du compte initial effacée machine éteinte, puis reset-admin avant que le service ait vérifié la base."""
    m = Machine(tmp_path, monkeypatch)
    f = tmp_path / "mdp"
    f.write_text(MDP)
    m.demarrer(mdp_fichier=str(f))
    (m.d / "secrets" / "admin-fichier.fait").unlink()
    m.env.delenv("ESSAI_SCEAU_SOCK")
    appli = Appli("essai", "1.0.0", m.d, m.d / "socle.sqlite")
    ctl(appli, ["reset-admin"])
    capsys.readouterr()
    ctl(appli, ["acces-lire"])
    sceau.geste_console(m.sys, capsys.readouterr().out.encode(), True)
    foi = sceau.lire_document(m.sys.copie)["enrolement"]
    assert foi["compte initial"] and foi["code"]
    assert connexion(m.demarrer(mdp_fichier=str(f)), "essai-admin").status_code == 401


def test_partition_absente_connexions_permises_et_dit(m):
    m.sys.partition = False
    assert connexion(m.demarrer()).status_code == 200 and m.alertes[0][0] == "acces-sans-copie"


def test_hors_appliance_rien_ne_change(tmp_path, monkeypatch):
    m = Machine(tmp_path, monkeypatch)
    c = m.demarrer(appliance=False)
    assert c.socle.garde is None and c.socle.acces.garde is None and c.socle.stock.marquer is None
    assert (m.d / "secrets" / "session.key").exists() and m.sys.copie is None


def test_moteur_alertes_connues_seulement():
    for a in ({"code": "autre", "niveau": "danger", "fr": "", "en": ""}, {"code": "acces-refuse", "niveau": "ok", "fr": "", "en": ""}):
        with pytest.raises(ValueError):
            sceau.operation_moteur(None, lambda *_: 1 / 0, "acces_alerter", **a)
