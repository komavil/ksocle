# SPDX-License-Identifier: AGPL-3.0-or-later
"""ksocle.appliance hors d'une appli : déclaration, unités, empreintes des essais communs, copie de la configuration vers la
destination de sauvegarde, suite d'une remise en service, page Système. Le moteur lui-même est joué dans chaque appli
(essais/appliance, posés par tools/integrer.py --essais)."""
import hashlib
import io
import json
import os
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

from ksocle import appliance
from ksocle import destinations as dl
from ksocle.admin.ctl import SANS_DESTINATION, secours

ICI = Path(__file__).resolve().parents[1]
T = appliance.Travail


@pytest.fixture
def rien(monkeypatch):
    monkeypatch.setattr(appliance, "_declaration", None)


def test_declaration_exigee(rien):
    with pytest.raises(appliance.ErreurDeclaration):
        appliance.declaration()
    d = appliance.declarer(nom="k-essai", uid=973, depot="org/k-essai")
    assert (d.var_donnees, d.redirections, d.port_https) == ("K_ESSAI_DONNEES", {("tcp", 443): 8443}, 8443)
    assert appliance.declaration() is d


@pytest.mark.parametrize("faux", [
    {"nom": "Essai"}, {"nom": "../x"}, {"paquet": "../x"}, {"assouplir": {"PrivateDevices": ("no", "")}}, {"uid": True}, {"uid": 1000}, {"depot": "sans-barre"}, {"port_https": 444}, {"port_https": 443, "redirections": {("tcp", 443): 8443}},
    {"reports_max": 37}, {"redirections": {("sctp", 1): 8443}}, {"redirections": {("tcp", 443): 443}},
    {"travaux": {"x": T("a", "b", 0)}}, {"travaux": {"X": T("a", "b", 1)}}, {"travaux": {"a": T("z", "b", 1), "b": T("z", "c", 1)}},
    {"actions": ("x",)}, {"coupure_garder": ("/api/v1/health",)}])
def test_declaration_incoherente(rien, faux):
    with pytest.raises(appliance.ErreurDeclaration):
        appliance.declarer(**{"nom": "essai", "uid": 973, "depot": "org/essai", **faux})


def test_commande_sans_declaration():
    """Sans paquet de déclaration, ou avec un nom piégé : refus avant tout import."""
    for a in ([], ["../x"], ["os.path"], ["x;y"]):
        p = subprocess.run([sys.executable, "-B", "-m", "ksocle.appliance", *a], cwd=ICI, capture_output=True, text=True)
        assert p.returncode and "usage" in p.stderr, a


def test_root_n_importe_que_la_bibliotheque_standard(tmp_path):
    """Crochets du socle : ni FastAPI, ni cryptography, ni le code de l'appli dans un processus root."""
    (tmp_path / "essai_socle").mkdir()
    (tmp_path / "essai_socle/__init__.py").write_text(
        "from ksocle.appliance import declarer\ndeclarer(nom='essai', uid=973, depot='org/essai')\n")
    code = ("import sys; avant = set(sys.modules); import essai_socle\n"
            "from ksocle.appliance import agent, ctl, cycle, formats, moteur, premier, unites, voie\n"
            "from ksocle import coupure\nmoteur.sceau(); moteur.setup()\n"
            "print([m for m in {x.split('.')[0] for x in set(sys.modules) - avant} if m not in sys.stdlib_module_names])")
    p = subprocess.run([sys.executable, "-I", "-B", "-c", f"import sys; sys.path[:0] = [{str(tmp_path)!r}, {str(ICI)!r}]\n" + code],
                       capture_output=True, text=True)
    assert p.returncode == 0, p.stderr
    # packaging : comparaison de versions de ksocle.cve, facultative (repli si absent) et du système, jamais de l'appli
    assert set(eval(p.stdout, {})) - {"packaging"} == {"essai_socle", "ksocle"}


def test_empreintes_des_essais_communs_a_jour():
    d = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in (ICI / "essais/appliance").glob("*.py")}
    assert json.loads((ICI / "ksocle/appliance/essais.json").read_text()) == d, "relancer tools/construire-wheel.py"


# ------------------------------------------------------------------ copie de la configuration sur la destination
@pytest.fixture
def app(tmp_path, monkeypatch):
    from ksocle.admin import destinations as da
    from ksocle.admin.stockage import Stockage
    (tmp_path / "main.py").write_text('VERSION = "0.0.1-alpha"\nraise SystemExit("appli importée")\n')
    monkeypatch.setenv("ESSAI_DONNEES", str(tmp_path / "d"))
    (tmp_path / "d").mkdir()
    s = Stockage(tmp_path / "d" / "socle.sqlite")
    s.poser("appbackup", {"destination": {"type": "smb", "serveur": "nas.exemple.lan", "partage": "sauvegardes"}})
    s.fermer()
    depot = tmp_path / "nas"
    depot.mkdir()
    vus = []

    def ouvrir(d, mdp, defaut, suffixe=dl.EXTENSION):          # le NAS, joué par un dossier ; refus traduits comme en vrai
        vus.append((d["type"], suffixe))
        return da._Ouverte({"type": "local", "chemin": str(depot)}, "", defaut, suffixe)
    monkeypatch.setattr(da, "ouvrir", ouvrir)
    return tmp_path, depot, vus


class Flux:
    def __init__(self, b=b""):
        self.buffer = io.BytesIO(b)


def lancer(app, monkeypatch, *a, entree=b""):
    sortie = Flux()
    sortie.write = lambda t: sortie.buffer.write(t.encode())
    sortie.flush = lambda: None
    with monkeypatch.context() as c:
        c.setattr(sys, "stdin", Flux(entree))
        c.setattr(sys, "stdout", sortie)
        r = secours("essai", str(app[0] / "main.py"), argv=["config-destination", *a])
    return r, sortie.buffer.getvalue()


def test_configuration_envoyee_relue_supprimee(app, monkeypatch):
    octets = bytes(range(256)) * 40
    (app[1] / "essai.kbak").write_bytes(b"sauvegarde")
    avant = sorted(p.name for p in (app[0] / "d").iterdir())
    assert lancer(app, monkeypatch, "envoyer", "essai-srv-01-20261230-101112-c12.kconf", entree=octets)[0] == 0
    assert (app[1] / "essai-srv-01-20261230-101112-c12.kconf").read_bytes() == octets
    assert lancer(app, monkeypatch, "lister") == (0, b"essai-srv-01-20261230-101112-c12.kconf\n")         # jamais les sauvegardes
    assert lancer(app, monkeypatch, "recuperer", "essai-srv-01-20261230-101112-c12.kconf", "20000") == (0, octets)
    assert lancer(app, monkeypatch, "recuperer", "essai-srv-01-20261230-101112-c12.kconf", "100") == (1, b"")
    assert lancer(app, monkeypatch, "supprimer", "essai.kbak")[0] == 1 and (app[1] / "essai.kbak").exists()
    assert lancer(app, monkeypatch, "supprimer", "essai-srv-01-20261230-101112-c12.kconf")[0] == 0 and not (app[1] / "essai-srv-01-20261230-101112-c12.kconf").exists()
    assert {s for _, s in app[2]} == {".kconf"}
    # aucun dossier de sauvegarde créé par une lecture
    assert sorted(p.name for p in (app[0] / "d").iterdir() if p.is_dir() and p.name not in ("secrets", "config")) == \
        [x for x in avant if (app[0] / "d" / x).is_dir() and x not in ("secrets", "config")]


@pytest.mark.parametrize("a", [("envoyer", "../x.kconf"), ("envoyer", "x.kbak"), ("recuperer", "a/b.kconf", "10"),
                               ("supprimer", "..kconf/x")])
def test_noms_refuses(app, monkeypatch, a):
    assert lancer(app, monkeypatch, *a, entree=b"x")[0] == 1
    assert list(app[1].iterdir()) == []


def test_sans_destination_distante(app, monkeypatch):
    from ksocle.admin.stockage import Stockage
    s = Stockage(app[0] / "d" / "socle.sqlite")
    s.poser("appbackup", {"destination": {"type": "local"}})
    s.fermer()
    assert lancer(app, monkeypatch, "lister")[0] == SANS_DESTINATION == 69
    (app[0] / "d" / "socle.sqlite").unlink()
    assert lancer(app, monkeypatch, "lister")[0] == SANS_DESTINATION and not (app[0] / "d" / "socle.sqlite").exists()
    assert lancer(app, monkeypatch, "lister", "x")[0] in (2, SANS_DESTINATION)


def test_suite_d_une_remise_en_service(app, monkeypatch):
    """Audit écrit sous le compte du service, à partir de ce que root lui passe ; jamais de coupure levée ici."""
    from ksocle.admin.stockage import Stockage
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps({"par": "console", "declencheurs": [{"id": "CVE-2026-1"}, "x"]})))
    assert secours("essai", str(app[0] / "main.py"), argv=["coupure-suite"]) == 0
    s = Stockage(app[0] / "d" / "socle.sqlite")
    lignes = [tuple(r) for r in s.lire("SELECT * FROM socle_audit")] if hasattr(s, "lire") else []
    s.fermer()
    if not lignes:
        import sqlite3
        c = sqlite3.connect(app[0] / "d" / "socle.sqlite")
        t = next(r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table' AND name LIKE '%audit%'"))
        lignes = c.execute(f"SELECT * FROM {t}").fetchall()
        c.close()
    assert any("security.cutoff_restored" in str(li) and "CVE-2026-1" in str(li) for li in lignes)


def test_page_systeme_d_une_appliance():
    from ksocle.admin import systeme
    a = systeme.info("essai", "1", 0.0, "", True, True)
    assert a["certificat"]["mode"] == "appliance" and isinstance(a["machine"]["ntp"], list)
    assert isinstance(a["machine"]["heure_synchro"], bool)
    c = systeme.info("essai", "1", 0.0, "", True)
    assert c["certificat"]["mode"] == "proxy" and c["machine"]["ntp"] is None and c["machine"]["heure_synchro"] is None


def test_destination_propre_a_l_appli(app, monkeypatch, tmp_path, capfd):
    """Appli qui a sa propre sauvegarde : elle ouvre elle-même sa destination ; aucune réglée ou panne : code dit au socle."""
    from ksocle.appbackup import ErreurSauvegarde
    (tmp_path / "nas-appli").mkdir()
    o = dl.Destination({"type": "local", "chemin": str(tmp_path / "nas-appli")}, types=("local",), suffixe=dl.CONFIGURATION)
    monkeypatch.setattr(sys, "stdin", Flux(b"signee"))

    def lance(ouvrir, *a):
        return secours("essai", "", argv=["config-destination", *a], version="9.9.9", ouvrir=ouvrir)
    assert lance(lambda: o, "envoyer", "x.kconf") == 0 and (tmp_path / "nas-appli" / "x.kconf").read_bytes() == b"signee"
    assert lance(lambda: None, "lister") == SANS_DESTINATION

    def panne():
        raise ErreurSauvegarde("auth")
    capfd.readouterr()
    assert lance(panne, "lister") == 1 and "destination de sauvegarde" in capfd.readouterr().err


@pytest.mark.parametrize("e,code", [(PermissionError(13, "refusé"), 65), (ValueError("réglages"), 65), (sqlite3.DatabaseError("file is not a database"), 65),
                                    (ConnectionRefusedError(111, "non"), 1), (TimeoutError("nas"), 1)])
def test_reglages_illisibles_ou_destination_injoignable(app, capfd, e, code):
    def ouvrir():
        raise e
    assert secours("essai", "", argv=["config-destination", "lister"], version="9.9.9", ouvrir=ouvrir) == code
    err = capfd.readouterr().err
    assert ("illisibles" in err) == (code == 65) and "Traceback" not in err


def test_panne_apres_ouverture_jamais_65(app, capfd):
    class Nas:
        def lister(self):
            raise OSError(5, "montage perdu")
    assert secours("essai", "", argv=["config-destination", "lister"], version="9.9.9", ouvrir=Nas) == 1


def test_base_du_socle_abimee_fermee_ou_occupee(app, monkeypatch, capfd):
    base = app[0] / "d" / "socle.sqlite"
    c = sqlite3.connect(base, isolation_level=None)
    c.execute("PRAGMA journal_mode=DELETE")
    c.execute("BEGIN EXCLUSIVE")
    vrai = sqlite3.connect
    with monkeypatch.context() as x:
        x.setattr(sqlite3, "connect", lambda *a, **k: vrai(*a, **{**k, "timeout": 0.1}))
        assert lancer(app, monkeypatch, "lister")[0] == 1                       # occupée : passager
    c.execute("ROLLBACK")
    c.close()
    (app[0] / "d").chmod(0)
    try:
        if not os.access(base, os.F_OK):                                        # root passe outre
            assert lancer(app, monkeypatch, "lister")[0] == 65
    finally:
        (app[0] / "d").chmod(0o700)
    for s in ("-wal", "-shm"):
        Path(f"{base}{s}").unlink(missing_ok=True)
    base.write_bytes(b"pas une base" * 900)
    capfd.readouterr()
    assert lancer(app, monkeypatch, "lister")[0] == 65 and "illisibles" in capfd.readouterr().err


def test_controle_autre_arborescence(tmp_path):
    """Dépôt qui garde packaging/ et une déclaration d'un seul fichier : mêmes refus, aux chemins déclarés."""
    from ksocle.appliance import controle
    (tmp_path / "packaging/systemd").mkdir(parents=True)
    (tmp_path / "demo").mkdir()
    (tmp_path / "demo/appliance.py").write_text("x = 1\n")
    assert controle.ecarts(tmp_path) == ["appliance : dossier absent"]
    assert controle.ecarts(tmp_path, "packaging") == ["packaging/<appli>_socle absent"]
    assert "--nom" in controle.ecarts(tmp_path, "packaging", "demo/appliance.py")[0]
    from ksocle.appliance.unites import COMMUNES, _nom
    u = _nom("demo", next(iter(COMMUNES)))
    (tmp_path / "packaging/systemd" / u).write_text("")
    e = "\n".join(controle.ecarts(tmp_path, "packaging", "demo/appliance.py", "demo", "tests/commun"))
    assert f"packaging/systemd/{u} : unité commune" in e and "tests/commun/test_voies.py : absent" in e
    assert 'SOCLE_SAIN="/usr/sbin/demo-ctl socle-sain" attendu' in e
    assert controle.main([str(tmp_path), "--appliance", "packaging", "--declaration", "demo/appliance.py", "--nom", "demo"]) == 1


@pytest.mark.parametrize("faux", [
    {"entree": "../x"}, {"unite_propre": True}, {"uid": 0, "unite_propre": True, "assouplir": {"TasksMax": ("1", "x")}},
    {"unites": ("x",)}, {"unites": ("../x.service",)}, {"appelants": {0: {"apropos"}}}, {"appelants": {973: {"apropos"}}},
    {"appelants": {1000: {"apropos"}}}, {"appelants": {962: {"reinitialiser"}}}, {"appelants": {962: {"acces_systeme_ouvrir"}}},
    {"appelants": {962: {"config_retour"}}}, {"appelants": {962: set()}}, {"appelants": {962: "apropos"}},
    {"setup_plus": ({"cle": "X"},)}, {"tables_reglages": ("x.txt:t",)}])
def test_options_incoherentes(rien, faux):
    with pytest.raises(appliance.ErreurDeclaration):
        appliance.declarer(**{"nom": "essai", "uid": 973, "depot": "org/essai", **faux})


def test_unite_propre_et_entree(rien, tmp_path):
    from ksocle.appliance import controle, unites
    appliance.declarer(nom="essai", uid=0, depot="org/essai", unite_propre=True, tables_reglages=("essai.db:reglages",))
    assert "essai.service" not in unites.textes() and "essai.service" in unites.activer()
    appliance.declarer(nom="essai", uid=973, depot="org/essai", entree="admin_main")
    assert " -m app._vendor.ksocle.serveur app.admin_main:app " in unites.textes()["essai.service"]
    (tmp_path / "appliance/systemd").mkdir(parents=True)
    (tmp_path / "appliance/essai_socle").mkdir()
    (tmp_path / "appliance/systemd/essai.service").write_text("")
    (tmp_path / "appliance/systemd/essai-premier.service").write_text("")
    f = tmp_path / "appliance/essai_socle/__init__.py"
    for t, permis in (("declarer(nom='essai')\n", False), ("declarer(nom='essai', uid=0, unite_propre=True)\n", True)):
        f.write_text(t)
        e = "\n".join(controle.ecarts(tmp_path))
        assert ("systemd/essai.service : unité commune" not in e) is permis and "essai-premier.service : unité commune" in e


def test_intouchables_declares(rien):
    base = dict(nom="essai", uid=973, depot="org/essai", travaux={"restau": T("a", "b", 60), "infini": T("c", "d", None)}, actions=("rejouer",), op=lambda *a: None)
    d = appliance.declarer(**base, intouchables=("restau", "infini"), actions_intouchables={"rejouer": ("e", "f")})
    assert d.intouchables == ("restau", "infini") and list(d.travaux) == ["restau", "infini"]
    assert appliance.declarer(**base).intouchables == ()
    for faux in ({"intouchables": ("absent",)}, {"intouchables": "restau"}, {"actions_intouchables": {"etat": ("e", "f")}},
                 {"actions_intouchables": {"rejouer": "ef"}}, {"actions_intouchables": {"rejouer": ("e", " ")}},
                 {"travaux": {appliance.RESTAURATION: T("x", "y", 60)}}, {"travaux": {"x": T(appliance.COMMUNS[appliance.RESTAURATION].fr, "y", 60)}}):
        with pytest.raises(appliance.ErreurDeclaration):
            appliance.declarer(**{**base, **faux})


def test_sous_module_du_service_et_ecarts(rien):
    base = dict(nom="essai", uid=973, depot="org/essai")
    assert appliance.declarer(**base, entree="api.main").entree == "api.main"
    for faux in ("api.", ".main", "api..main", "api/main", "api.main:app", "a b", ""):
        with pytest.raises(appliance.ErreurDeclaration):
            appliance.declarer(**base, entree=faux)
    op = dict(actions=("jeton", "interne"), op=lambda *a: None)
    assert appliance.declarer(**base, **op).actions_page == ()
    assert appliance.declarer(**base, **op, actions_page=("jeton",), ecarts={"soft-reboot": "r", "x-y.service": "r"}).actions_page == ("jeton",)
    for faux in ({"actions_page": ("etat",)}, {"actions_page": "jeton"}, {"actions_page": ("jeton",), "appelants": {960: ("jeton",)}},
                 {"ecarts": {"kexec": "r"}}, {"ecarts": {"soft-reboot": " "}}, {"ecarts": {"x.timer": "r"}}):
        with pytest.raises(appliance.ErreurDeclaration):
            appliance.declarer(**base, **op, **faux)


@pytest.mark.parametrize("premier", ["zz_socle.configuration", "ksocle.appliance.moteur", "ksocle.appliance.cycle"])
def test_ordre_des_imports_indifferent(tmp_path, premier):
    """La déclaration donne un format défini dans un module qui importe lui-même le moteur."""
    d = tmp_path / "zz_socle"
    d.mkdir()
    (d / "__init__.py").write_text("from ksocle.appliance import declarer\ndef f():\n    from .configuration import F\n    return F('zz')\n"
                                   "declarer(nom='zz', uid=973, depot='o/zz', format=f)\n")
    (d / "configuration.py").write_text("from ksocle.appliance import cycle, moteur as m\nfrom ksocle.appliance.formats import FormatJson\nclass F(FormatJson): pass\n")
    p = subprocess.run([sys.executable, "-c", f"import zz_socle, importlib; importlib.import_module({premier!r})\n"
                        "from ksocle.appliance import moteur as m\nprint(type(m.FORMAT).__name__, m.FORMAT is m._format())"],
                       env={"PYTHONPATH": f"{tmp_path}:{ICI}", "PATH": "/usr/bin"}, capture_output=True, text=True, timeout=60)
    assert p.stdout.split() == ["F", "True"], p.stderr


def test_travail_ferme_dans_un_autre_fil(tmp_path, monkeypatch):
    """Générateur ouvert dans un fil, fermé dans un autre (réponse en flux) : annonce retirée, et l'ancien contexte n'est plus exempté."""
    import contextvars
    import threading
    import time
    from ksocle.admin.messages import Refus
    from ksocle.appliance import travaux
    monkeypatch.setenv("ZZ_PAUSE", str(tmp_path / "pause.json"))
    monkeypatch.setattr(travaux, "_dossier", None)
    monkeypatch.setattr(travaux, "_pause", "")
    travaux.demarrer(tmp_path, "zz")
    ctx, g = contextvars.copy_context(), travaux.en_cours("envoi")
    ctx.run(g.__enter__)
    assert len(list((tmp_path / "travaux").iterdir())) == 1
    (tmp_path / "pause.json").write_text(json.dumps({"fin": time.clock_gettime(time.CLOCK_BOOTTIME) + 60}))
    ctx.run(travaux.exiger)                                  # suite du travail ouvert : permise
    erreurs = []

    def fermer():
        try:
            g.__exit__(None, None, None)
        except BaseException as e:  # noqa: BLE001
            erreurs.append(e)
    f = threading.Thread(target=fermer)
    f.start()
    f.join()
    assert not erreurs and not list((tmp_path / "travaux").iterdir())
    with pytest.raises(Refus):
        ctx.run(travaux.exiger)
