# SPDX-License-Identifier: AGPL-3.0-or-later
"""Accès de confiance (ksocle.confiance) : un service compromis, qui écrit la base et parle au moteur root, ne se fabrique pas un
administrateur capable de confirmer une action root ; les gestes légitimes, eux, gardent ou retrouvent cette confiance. Même banc que
test_sceau_admin : vraie appli, vrai socket du moteur root."""
import json
import shutil
import sqlite3
import time

import pytest

from ksocle import confiance, sceau
from ksocle.admin import scelles
from ksocle.admin.acces import hacher, totp_a
from ksocle.admin.ctl import approuver as ctl_approuver
from test_sceau import Socle as SocleMachine
from test_sceau_admin import MDP, PIRATE, Machine, connexion

AUTRE = "mot-de-passe-de-l-autre"


@pytest.fixture(autouse=True)
def _frein():
    confiance._echecs.clear()


@pytest.fixture
def m(tmp_path, monkeypatch):
    m = Machine(tmp_path, monkeypatch, confiance=True)
    m.c = c = m.demarrer()
    s = c.post("/api/v1/setup/start", json={"code": (m.d / "secrets" / "enroll-code").read_text()}).json()["session"]
    assert c.post("/api/v1/setup/account", json={"session": s, "username": "chef", "password": MDP, "totp": False}).status_code == 200
    m.setup = s
    assert connexion(c).status_code == 200
    m.alertes.clear()
    yield m
    m.srv.shutdown()
    m.srv.server_close()


def root(m, u="chef", mdp=MDP):
    return confiance.verifier(m.sys, u, mdp) is not None


def creer(c, u="bob", mdp=AUTRE, role="admin", preuve=MDP):
    return c.post("/api/v1/access/local", json={"username": u, "password": mdp, "role": role, "reauth_password": preuve})


def service_compromis(m, acces, preuves=None):
    """Ce que le compte du service peut faire : n'importe quelle demande au moteur root."""
    return scelles.appeler(m.sock, "acces_sceller", copie=json.dumps(acces if "acces" in acces else {"format": 1, "acces": acces}),
                           **({"preuves": preuves} if preuves else {}))


def foi(m):
    return sceau.lire_document(m.sys.copie)


def pirate(role="admin", mdp=PIRATE):
    return {"hash": hacher(mdp), "role": role, "totp_secret": None, "totp_etat": "off", "cree": 1.0, "origine": "web"}


# ------------------------------------------------------------------ attaques : service compromis
def test_compte_scelle_sans_preuve_ne_confirme_rien(m):
    a = foi(m)
    a["comptes"]["intrus"] = pirate()
    service_compromis(m, a)
    assert not root(m, "intrus", PIRATE) and root(m)
    assert m.alertes[-1][:2] == (confiance.ALERTE, "warning") and "intrus" in m.alertes[-1][2]


def test_mot_de_passe_du_compte_approuve_remplace(m):
    a = foi(m)
    a["comptes"]["chef"]["hash"] = hacher(PIRATE)
    service_compromis(m, a)
    assert not root(m, mdp=PIRATE) and not root(m)


@pytest.mark.parametrize("preuve", [
    {"utilisateur": "chef", "secret": "faux"}, {"utilisateur": "intrus", "secret": PIRATE}, {"utilisateur": "chef"}, {}, "x", None,
    {"utilisateur": "chef", "secret": PIRATE, "source": "oidc"}, {"utilisateur": "chef", "secret": PIRATE, "source": "ad"}])
def test_fausse_preuve(m, preuve):
    a = foi(m)
    a["comptes"]["intrus"] = pirate()
    for cible in ("comptes intrus", "*"):
        service_compromis(m, a, [{"cible": cible, **preuve} if isinstance(preuve, dict) else preuve])
    assert not root(m, "intrus", PIRATE) and root(m)


def test_liste_ecrite_par_le_service_ignoree(m):
    a = foi(m)
    a["comptes"]["intrus"] = pirate()
    e = confiance._admins(a)
    service_compromis(m, {"format": 1, "acces": a, "confiance": {"comptes": e, "connexions": {}, "ouvert": True, "en_attente": []}})
    assert not root(m, "intrus", PIRATE)


def test_version_d_avant_puis_remontee(m):
    """Une version sans liste scelle ce que son service veut ; au retour, la liste de root, laissée en place, vaut toujours."""
    a = foi(m)
    a["comptes"]["intrus"] = pirate()
    m.sys.copie = sceau.document(a)
    assert not root(m, "intrus", PIRATE) and root(m)
    m.sys.copie = None                                           # copie retirée par le socle (version qui ne scelle pas)
    service_compromis(m, a)
    assert not root(m, "intrus", PIRATE) and root(m)


def test_nouveau_code_ne_rouvre_pas_la_machine(m):
    a = foi(m)
    a["comptes"] = {}
    service_compromis(m, a)
    a["enrolement"]["code"] = "NOUVEAU"
    sceau.geste_console(m.sys, sceau.document(a), False)
    service_compromis(m, {"comptes": {"intrus": pirate()}})
    assert not root(m, "intrus", PIRATE)


def test_liste_abimee(m, monkeypatch):
    monkeypatch.setattr("getpass.getpass", lambda q: MDP)
    m.sys.autres["confiance"] = b"{"
    assert not root(m)
    assert ctl_approuver(m.sys, "chef") == 0 and root(m)


def test_tout_effacer_puis_revenir(m):
    """Copie vidée, puis un compte seul : la machine ne redevient pas « neuve »."""
    service_compromis(m, {"comptes": {}, "jetons": {}, "connexions": {}, "enrolement": {"code": "AAAA"}})
    service_compromis(m, {"comptes": {"intrus": pirate()}})
    assert not root(m, "intrus", PIRATE)
    with pytest.raises(RuntimeError):
        scelles.appeler(m.sock, "acces_sceller", copie="{}")


def test_code_totp_ne_confirme_pas(m):
    """La clé TOTP est lisible par le service : un code n'est pas une preuve pour root."""
    sec = m.c.post("/api/v1/me/totp/start", json={"password": MDP}).json()["totp_secret"]
    assert m.c.post("/api/v1/me/totp/enable", json={"code": totp_a(sec, int(time.time())), "password": MDP}).status_code == 200
    assert root(m) and not root(m, mdp=totp_a(sec, int(time.time())))
    r = creer(m.c, preuve=totp_a(sec, int(time.time()) + 30))
    assert r.status_code == 401 and r.json()["key"] == "auth.reauth_mdp"
    assert creer(m.c, u="lecteur", role="reader", preuve=totp_a(sec, int(time.time()) + 30)).status_code == 200


def test_essais_freines(m):
    for _ in range(confiance.ECHECS_MAX):
        assert not root(m, mdp="faux")
    assert not root(m)
    confiance._echecs[:] = [time.time() - confiance.ECHECS_S - 1] * confiance.ECHECS_MAX
    assert root(m)


def test_ecriture_directe_par_root_n_approuve_pas(m):
    """Restauration appliquée par le moteur root d'une appli (DepotSocle) à partir d'un fichier venu du service."""
    a = foi(m)
    a["comptes"]["intrus"] = pirate()
    sceau.DepotSocle(m.sys).sceller(sceau.document(a))
    assert not root(m, "intrus", PIRATE) and root(m)


def test_preuve_oubliee_apres_un_echec(m):
    g = m.c.socle.garde
    with pytest.raises(ZeroDivisionError):
        with g.prouver("comptes bob", {"utilisateur": "chef", "secret": MDP}):
            1 / 0
    assert not g._preuves
    assert m.c.patch("/api/v1/access/local/chef", json={"role": "admin", "reauth_password": MDP}).status_code == 200
    assert not g._preuves                                        # rien n'a changé : la preuve ne servira pas à un autre geste


def test_retrograde_puis_remis_sans_preuve(m):
    assert creer(m.c).status_code == 200 and root(m, "bob", AUTRE)
    a = foi(m)
    a["comptes"]["bob"]["role"] = "reader"
    service_compromis(m, a)
    a["comptes"]["bob"]["role"] = "admin"
    service_compromis(m, a)
    assert not root(m, "bob", AUTRE)


# ------------------------------------------------------------------ gestes légitimes
def test_premier_administrateur_approuve_et_garde_au_redemarrage(m):
    assert root(m)
    assert connexion(m.demarrer()).status_code == 200 and root(m) and not m.alertes


def test_compte_cree_et_mot_de_passe_change_avec_preuve(m):
    assert creer(m.c).status_code == 200 and root(m, "bob", AUTRE)
    assert [a[0] for a in m.alertes] == [confiance.ALERTE_REPRIS]      # approuvé, et nommé
    r = m.c.post("/api/v1/me/password", json={"current": MDP, "password": MDP + "3", "confirmation": MDP + "3"})
    assert r.status_code == 200, r.text
    assert root(m, mdp=MDP + "3") and not root(m) and len(m.alertes) == 1


def test_promotion_avec_preuve(m):
    assert creer(m.c, role="reader").status_code == 200 and not root(m, "bob", AUTRE)
    assert m.c.patch("/api/v1/access/local/bob", json={"role": "admin", "reauth_password": MDP}).status_code == 200
    assert root(m, "bob", AUTRE)


def test_compte_sans_preuve_approuve_plus_tard(m):
    s = m.c.socle
    s.acces.creer_local("bob", AUTRE, "admin", False)            # session d'entreprise : aucune preuve locale
    s.garde.valider()
    s.acces.sceller_maintenant()
    l = {x["utilisateur"]: x["a_approuver"] for x in m.c.get("/api/v1/access/local").json()}
    assert l == {"chef": False, "bob": True} and not root(m, "bob", AUTRE)
    assert connexion(m.c, "bob", AUTRE).status_code == 200       # l'interface reste ouverte
    r = m.c.post("/api/v1/access/local/bob/approve", json={"reauth_password": AUTRE})
    assert r.status_code == 403 and r.json()["key"] == "compte.approuve_refus"
    with pytest.raises(Exception, match="bob"):
        s.acces.exiger_approuve("bob")
    connexion(m.c)
    # dernier compte approuvé : gardé tant qu'aucun autre ne l'est
    r = m.c.request("DELETE", "/api/v1/access/local/chef", json={"confirmation": MDP})
    assert r.status_code == 409 and r.json()["key"] == "compte.dernier_approuve"
    r = m.c.post("/api/v1/access/local/bob/approve", json={"reauth_password": MDP})
    assert r.status_code == 200 and not any(x["a_approuver"] for x in r.json()) and root(m, "bob", AUTRE)
    assert m.alertes[-1][:2] == (confiance.ALERTE, "ok")
    assert m.c.post("/api/v1/access/local/zoe/approve", json={"reauth_password": MDP}).status_code == 404


def test_approuve_a_la_console(m, capsys, monkeypatch):
    saisi = [PIRATE, AUTRE, AUTRE]
    monkeypatch.setattr("getpass.getpass", lambda q: saisi.pop(0))
    a = foi(m)
    a["comptes"]["bob"] = pirate(mdp=AUTRE)
    service_compromis(m, a)
    assert ctl_approuver(m.sys) == 0 and "bob : à approuver" in capsys.readouterr().out
    assert ctl_approuver(m.sys, "bob") == 1 and not root(m, "bob", AUTRE)       # pas SON mot de passe : empreinte remplacée ?
    assert ctl_approuver(m.sys, "zoe") == 1 and ctl_approuver(m.sys, "bob") == 0
    assert root(m, "bob", AUTRE) and root(m)


def test_approuve_a_la_console_vu_par_le_service(m, monkeypatch):
    s = m.c.socle
    s.acces.creer_local("bob", AUTRE, "admin", False)
    s.garde.valider()
    assert s.garde.en_attente == ["bob"]
    monkeypatch.setattr("getpass.getpass", lambda q: AUTRE)
    assert ctl_approuver(m.sys, "bob") == 0
    assert not any(x["a_approuver"] for x in m.c.get("/api/v1/access/local").json())
    s.acces.exiger_approuve("bob")


def test_alerte_suit_un_geste_de_la_console(m, monkeypatch):
    s = m.c.socle
    s.acces.creer_local("bob", AUTRE, "admin", False)
    s.garde.valider()
    vus = []
    monkeypatch.setattr("getpass.getpass", lambda q: AUTRE)
    assert ctl_approuver(m.sys, "bob", lambda *a: vus.append(a[:2])) == 0
    sceau.geste_console(m.sys, sceau.document({**foi(m), "comptes": {}}), True, alerter=lambda *a: vus.append(a[:2]))
    assert vus == [(confiance.ALERTE, "ok")] * 2 + [(confiance.ALERTE_REPRIS, "ok")]


def test_alerte_des_approuves_pas_levee_par_le_service(m):
    """Mot de passe d'un administrateur capté : pirate approuvé, puis son mot de passe changé avec sa propre preuve."""
    creer(m.c, "pirate", AUTRE, preuve=MDP)
    a = foi(m)
    a["comptes"]["pirate"] = pirate()
    vus = []
    confiance.sceller(m.sys, sceau.document(a), [{"cible": "comptes pirate", "utilisateur": "pirate", "secret": AUTRE}], alerter=lambda *x: vus.append(x))
    assert root(m, "pirate", PIRATE) and confiance.lire(m.sys)["signales"] == ["pirate"] and not [x for x in vus if x[1] == "ok"]
    for code in (confiance.ALERTE, confiance.ALERTE_REPRIS):
        with pytest.raises(ValueError):
            sceau.operation_moteur(m.sys, lambda *x: vus.append(x), "acces_alerter", code=code, niveau="warning", fr="rien", en="nothing")


def test_alerte_des_approuves_levee(m, capsys):
    creer(m.c, "bob", AUTRE, preuve=MDP)
    assert confiance.lire(m.sys)["signales"] == ["bob"] and m.alertes[-1][:2] == (confiance.ALERTE_REPRIS, "warning")
    assert m.c.request("DELETE", "/api/v1/access/local/bob", json={"confirmation": MDP}).status_code == 200
    assert m.alertes[-1][:2] == (confiance.ALERTE_REPRIS, "ok")                 # compte supprimé
    creer(m.c, "zoe", AUTRE, preuve=MDP)
    vus = []
    assert ctl_approuver(m.sys, "", lambda *a: vus.append(a[:2])) == 0 and "zoe" in capsys.readouterr().out
    assert vus == [(confiance.ALERTE_REPRIS, "ok")] and confiance.lire(m.sys)["signales"] == [] and root(m, "zoe", AUTRE)


def test_reponse_de_creation_dit_a_approuver(m):
    """Administrateur connecté mais pas approuvé : le compte qu'il crée ne l'est pas non plus, et l'interface le montre."""
    s = m.c.socle
    s.acces.creer_local("bob", AUTRE, "admin", False)
    s.garde.valider()
    connexion(m.c, "bob", AUTRE)
    r = creer(m.c, "zoe", AUTRE, preuve=AUTRE)
    assert {x["utilisateur"] for x in r.json() if x["a_approuver"]} == {"bob", "zoe"}


def test_frein_annule_le_changement(m):
    """Preuve juste pendant le frein : rien n'est changé, l'administrateur approuvé le reste."""
    confiance._echecs[:] = [time.time()] * confiance.ECHECS_MAX
    r = m.c.post("/api/v1/me/password", json={"current": MDP, "password": MDP + "3", "confirmation": MDP + "3"})
    assert r.status_code == 503 and r.json()["key"] == "sceau.frein"
    confiance._echecs.clear()
    assert connexion(m.c).status_code == 200 and root(m)


def test_reglage_incomplet_refuse():
    from types import SimpleNamespace
    with pytest.raises(ValueError, match="confirmer_acces"):
        scelles.creer(SimpleNamespace(nom="essai", confiance=True, confirmer_acces=False), None, None)


def test_verrou_commun_au_moteur_et_a_la_console(tmp_path):
    import fcntl
    s = SocleMachine()
    s.RUN = str(tmp_path)
    vide = sceau.document({"comptes": {}})
    with confiance.verrou(s):
        sceau.geste_console(s, vide, True)                      # même geste : pas de blocage sur soi-même
        with open(tmp_path / "confiance.lock") as f, pytest.raises(BlockingIOError):
            fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)        # un autre processus attend
    with open(tmp_path / "confiance.lock") as f:
        fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)


def test_reset_admin_rouvre_au_premier_administrateur(m):
    acces = foi(m)
    acces["comptes"] = {}
    acces["enrolement"]["code"] = "NOUVEAU"
    sceau.geste_console(m.sys, sceau.document(acces), True)
    assert not root(m)
    service_compromis(m, {**acces, "comptes": {"neuf": pirate(mdp=AUTRE)}, "enrolement": {}})
    assert root(m, "neuf", AUTRE)
    service_compromis(m, {"comptes": {"neuf": pirate(mdp=AUTRE), "intrus": pirate()}})
    assert not root(m, "intrus", PIRATE)


def test_connexion_d_entreprise(m):
    ad = {"actif": True, "serveurs": ["ldaps://ad.exemple.lan:636"], "base_dn": "dc=x", "groupes_admin": ["admins"]}
    g, st = m.c.socle.garde, m.c.socle.stock

    def valeur():
        return foi(m)["connexions"]["ad"]
    with g.prouver("connexions ad", {"utilisateur": "chef", "secret": MDP}):
        st.poser("ad", ad)
    g.valider()
    assert confiance.connexion_approuvee(m.sys, "ad", valeur())
    assert confiance.connexion_approuvee(m.sys, "ad", {"valeur": json.dumps(dict(reversed(ad.items())), indent=2)})
    st.poser("ad", {**ad, "serveurs": ["ldaps://pirate.exemple:636"]})
    g.valider()
    assert not confiance.connexion_approuvee(m.sys, "ad", valeur())


def test_preuve_d_une_session_ad_verifiee_par_le_moteur(m, monkeypatch, capsys):
    a = foi(m)
    a["comptes"]["bob"] = pirate()
    vus = []
    attente = confiance.sceller(m.sys, sceau.document(a), [{"cible": "comptes bob", "utilisateur": "x", "secret": "s", "source": "ad"}],
                                lambda q: vus.append(q) or True)
    assert vus == [{"utilisateur": "x", "secret": "s", "source": "ad"}] and not attente and root(m, "bob", PIRATE)
    a["connexions"] = {"ad": {"valeur": '{"actif": true}'}}      # réglage changé sans preuve : signalé si le moteur accepte une session AD
    assert confiance.sceller(m.sys, sceau.document(a), None, lambda q: True) == ["connexions ad"]
    monkeypatch.setattr("builtins.input", lambda q: "non")
    assert ctl_approuver(m.sys, "--ad") == 1 and confiance.lire(m.sys)["en_attente"] == ["connexions ad"]

    def change(q):
        a["connexions"] = {"ad": {"valeur": json.dumps({"actif": True, "serveurs": ["ldaps://pirate\x1b[2J"]})}}
        confiance.sceller(m.sys, sceau.document(a), None, lambda q: True)
        return "oui"
    monkeypatch.setattr("builtins.input", change)                     # changé pendant la lecture : ce n'est plus ce qui a été montré
    assert ctl_approuver(m.sys, "--ad") == 1 and confiance.lire(m.sys)["en_attente"] == ["connexions ad"]
    monkeypatch.setattr("builtins.input", lambda q: "oui")
    capsys.readouterr()
    assert ctl_approuver(m.sys, "--ad") == 0 and confiance.lire(m.sys)["en_attente"] == []
    vu = capsys.readouterr().out
    assert "ldaps://pirate" in vu and "\x1b" not in vu


def test_reglage_ad_montre_en_entier(m, capsys):
    """Un serveur ajouté après une longue liste, ou une clé inconnue, ne passe pas inaperçu."""
    a = foi(m)
    v = {"serveurs": [f"ldaps://dc{i}.exemple.lan" for i in range(5)] + ["ldaps://intrus"], "attribut_utilisateur": "mail", "inconnue": 7,
         "mot_de_passe": "tres-secret"}
    a["connexions"] = {"ad": {"valeur": json.dumps(v)}}
    confiance.sceller(m.sys, sceau.document(a), None, lambda q: True)
    lignes = confiance.reglage_ad(m.sys)[0]
    assert {("serveurs", "ldaps://intrus"), ("attribut_utilisateur", "mail"), ("inconnue", "7")} <= set(lignes)
    assert "tres-secret" not in str(lignes)
    for trop in (["ldaps://dc"] * 70 + ["ldaps://intrus"], ["x" * 500]):
        a["connexions"] = {"ad": {"valeur": json.dumps({"serveurs": trop})}}
        confiance.sceller(m.sys, sceau.document(a), None, lambda q: True)
        assert ctl_approuver(m.sys, "--ad") == 1 and confiance.lire(m.sys)["en_attente"] == ["connexions ad"]
    assert "trop long" in capsys.readouterr().err


def test_reset_admin_avec_une_connexion_d_entreprise_active(m):
    """Redémarrage entre reset-admin et la création du compte : le premier administrateur est quand même approuvé."""
    a = foi(m)
    a["connexions"] = {"oidc": {"valeur": '{"actif": true}'}}
    confiance.sceller(m.sys, sceau.document(a))
    sceau.geste_console(m.sys, sceau.document({**a, "comptes": {}}), True)
    for _ in range(2):
        confiance.sceller(m.sys, sceau.document({**a, "comptes": {}}))
        assert confiance.lire(m.sys)["ouvert"]
    confiance.sceller(m.sys, sceau.document({**a, "comptes": {"neuf": pirate()}}))
    assert root(m, "neuf", PIRATE) and not confiance.lire(m.sys)["ouvert"]


def test_reset_admin_pendant_un_appel_a_l_annuaire(m):
    """La demande partie avant le geste est annulée : elle ne remet pas les administrateurs retirés."""
    a = foi(m)
    a["comptes"]["bob"] = pirate()
    vide = {**foi(m), "comptes": {}}

    def annuaire(q):
        sceau.geste_console(m.sys, sceau.document(vide), True)
        return True
    with pytest.raises(RuntimeError, match="reset-admin"):
        confiance.sceller(m.sys, sceau.document(a), [{"cible": "comptes bob", "utilisateur": "x", "secret": "s", "source": "ad"}], annuaire)
    c = confiance.lire(m.sys)
    assert c["ouvert"] and not c["comptes"] and not root(m) and not root(m, "bob", PIRATE)
    a["comptes"] = {"neuf": pirate()}                               # premier administrateur ensuite : approuvé
    confiance.sceller(m.sys, sceau.document(a))
    assert root(m, "neuf", PIRATE)


def test_preuves_ad_freinees_et_hors_du_verrou(m):
    a, appels = foi(m), []
    a["comptes"]["bob"] = pirate()

    def annuaire(q):
        appels.append(confiance._profondeur)
        return False
    preuves = [{"cible": "comptes bob", "utilisateur": "x", "secret": f"s{i}", "source": "ad"} for i in range(20)]
    for _ in range(5):
        with pytest.raises(RuntimeError, match="essais"):
            confiance.sceller(m.sys, sceau.document(a), preuves, annuaire)
    assert appels == [0] * confiance.ECHECS_MAX and not root(m, "bob", PIRATE)


def test_approbation_par_preuve_signalee(m):
    """Mot de passe d'un administrateur utilisé par un service compromis : l'accès approuvé est nommé."""
    n = len(m.alertes)
    creer(m.c, "bob", AUTRE, preuve=MDP)
    assert root(m, "bob", AUTRE)
    assert [x for x in m.alertes[n:] if x[0] == confiance.ALERTE_REPRIS and "bob" in x[2]]
    creer(m.c, "zoe", AUTRE, preuve=MDP)
    assert root(m, "zoe", AUTRE) and "bob, zoe" in [x for x in m.alertes if x[0] == confiance.ALERTE_REPRIS][-1][2]    # bob pas caché
    n = len(m.alertes)                                              # son propre mot de passe : rien à signaler
    assert m.c.post("/api/v1/me/password", json={"current": MDP, "password": MDP + "3", "confirmation": MDP + "3"}).status_code == 200
    assert root(m, mdp=MDP + "3") and not [x for x in m.alertes[n:] if x[0] == confiance.ALERTE_REPRIS]


def test_changer_puis_revenir_sans_preuve(m):
    """Mot de passe qui a fuité, changé, puis ancienne empreinte rescellée : elle ne redevient pas de confiance."""
    a = foi(m)
    assert m.c.post("/api/v1/me/password", json={"current": MDP, "password": MDP + "3", "confirmation": MDP + "3"}).status_code == 200
    service_compromis(m, a)
    assert not root(m) and not root(m, mdp=MDP + "3")


def test_calcul_borne():
    assert not confiance.verifier_mdp("x", "scrypt$15$8$999999$AAAA$AAAA") and not confiance.verifier_mdp("x", "scrypt$99$8$1$AAAA$AAAA")


def test_assistant_connexion_reglee_apres_le_compte(m):
    r = m.c.put("/api/v1/setup/access", json={"session": m.setup, "ad": {
        "actif": True, "serveurs": ["ldaps://ad.exemple.lan:636"], "base_dn": "dc=x", "compte_liaison": "x", "mot_de_passe": "y",
        "groupes_admin": ["admins"]}})
    assert r.status_code == 200, r.text
    assert confiance.connexion_approuvee(m.sys, "ad", foi(m)["connexions"]["ad"])


def test_mise_a_niveau_sans_liste(m):
    """Copie d'une version sans liste : ses administrateurs sont approuvés, pas ceux que le premier scellement ajoute."""
    a = foi(m)
    a["comptes"]["bob"] = pirate(mdp=AUTRE)
    m.sys.copie = sceau.document(a)
    m.sys.autres.clear()
    assert root(m)
    a["comptes"]["intrus"] = pirate()
    service_compromis(m, a)
    assert root(m) and root(m, "bob", AUTRE) and not root(m, "intrus", PIRATE)
    noms = [x for x in m.alertes if x[0] == confiance.ALERTE_REPRIS]
    assert len(noms) == 1 and "bob, chef." in noms[0][2]         # dit une fois qui peut confirmer


def test_copie_d_un_ancien_format_convertie_par_root():
    s = SocleMachine()
    s.copie = sceau.document({"principal": {"admin": {"hash": "x"}}})
    bon = {"comptes": {"chef": pirate(mdp=MDP)}, "socle": {"format": {"version": 1}}}
    ajoute = {**bon, "comptes": {**bon["comptes"], "intrus": pirate()}}
    confiance.sceller(s, sceau.document(ajoute), convertir=lambda b: sceau.document(bon))
    assert confiance.verifier(s, "chef", MDP) and not confiance.verifier(s, "intrus", PIRATE)


def test_partition_absente(m):
    m.sys.partition = False
    assert not root(m)
    c = m.demarrer()
    with pytest.raises(Exception, match="onsole"):
        c.socle.acces.exiger_approuve("chef")
    m.sys.partition, m.sys.copie = True, None
    assert not root(m)


def test_appli_sans_confirmation_par_ses_comptes(tmp_path, monkeypatch):
    m = Machine(tmp_path, monkeypatch)
    try:
        c = m.demarrer()
        c.socle.acces.creer_local("chef", MDP, "admin", False)
        c.socle.garde.valider()
        c.socle.acces.creer_local("bob", AUTRE, "admin", False)
        c.socle.garde.valider()
        assert not m.sys.autres and not any(a[0] == confiance.ALERTE for a in m.alertes)
        assert not any(x["a_approuver"] for x in c.socle.acces.lister_locaux())
    finally:
        m.srv.shutdown()
        m.srv.server_close()


# ------------------------------------------------------------------ sauvegarde : session volée
def test_sauvegarde_session_volee(m):
    c = m.c
    for corps in ({"phrase": "phrase-du-voleur-1", "phrase_confirmation": "phrase-du-voleur-1"},
                  {"destination": {"type": "local", "chemin": "/tmp/ailleurs"}}, {"mot_de_passe": "x"}):
        assert c.put("/api/v1/appbackup", json=corps).json()["key"] == "auth.reauth"
    assert c.post("/api/v1/appbackup/create", json={"passphrase": "phrase-du-voleur-1"}).json()["key"] == "auth.reauth"
    assert c.post("/api/v1/config/export", json={"passphrase": "phrase-du-voleur-1"}).json()["key"] == "auth.reauth"
    ph = "phrase-de-l-administrateur"
    d = c.get("/api/v1/appbackup").json()["destination"]
    assert c.put("/api/v1/appbackup", json={"phrase": ph, "phrase_confirmation": ph, "reauth_password": MDP}).status_code == 200
    assert c.put("/api/v1/appbackup", json={"destination": d, "retention": 30, "planif": {"actif": True}}).status_code == 200     # rien de sensible
    for corps in ({"retention": 1}, {"planif": {"actif": False}}):                       # copies effacées, sauvegarde coupée
        assert c.put("/api/v1/appbackup", json=corps).json()["key"] == "auth.reauth"
    assert c.put("/api/v1/appbackup", json={"retention": 5, "planif": {"actif": False}, "reauth_password": MDP}).status_code == 200
    assert c.post("/api/v1/appbackup/create", json={}).status_code == 200


def test_restauration_approuve_les_comptes_de_la_sauvegarde(m):
    c = m.c
    assert creer(c).status_code == 200
    assert c.request("DELETE", "/api/v1/access/local/bob", json={"confirmation": MDP}).status_code == 200
    assert not root(m, "bob", AUTRE)
    d = m.d / "restauration-essai"
    d.mkdir()
    a = foi(m)
    a["comptes"]["bob"] = pirate(mdp=AUTRE)
    # même chemin que sauvegarde.appliquer : base de la sauvegarde, preuve de l'administrateur
    shutil.copy(m.d / "socle.sqlite", d / "socle.sqlite")
    for x in ("-wal", "-shm"):
        if (m.d / f"socle.sqlite{x}").exists():
            shutil.copy(m.d / f"socle.sqlite{x}", d / f"socle.sqlite{x}")
    q = sqlite3.connect(d / "socle.sqlite", isolation_level=None)
    q.execute("INSERT INTO socle_comptes(utilisateur, hash, role, totp_etat, cree, origine) VALUES('bob', ?, 'admin', 'off', 1, 'web')",
              (a["comptes"]["bob"]["hash"],))
    q.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    q.close()
    assert c.socle.garde.accepter_restauration(d, "socle.sqlite", preuve={"utilisateur": "chef", "secret": MDP})
    assert root(m, "bob", AUTRE) and root(m)
