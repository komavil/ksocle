# SPDX-License-Identifier: AGPL-3.0-or-later
"""Accès scellés (T-13) : attaques sur le disque de données machine éteinte, puis cas où un administrateur légitime ne doit
jamais perdre son accès. Base SQLite réelle, socle simulé (deux dossiers : disque système, disque de données)."""
import asyncio
import contextlib
import json
import sqlite3

import pytest

from ksocle import sceau

COMPTE = 'CREATE TABLE IF NOT EXISTS compte (nom TEXT PRIMARY KEY, mdp TEXT, role TEXT, derniere INTEGER)'
REGLAGE = 'CREATE TABLE IF NOT EXISTS reglage (k TEXT PRIMARY KEY, v TEXT)'


class Socle:
    """Ce que ksocle appelle du socle."""
    def __init__(self):
        self.copie, self.partition, self.panne, self.ecritures, self.autres = None, True, False, 0, {}

    def sceaux_possibles(self):
        return self.partition

    def sceau_lire(self, nom):
        if not self.partition:
            return None
        return self.copie if nom == 'acces' else self.autres.get(nom)

    def sceller(self, nom, b, secours=False):
        if self.panne and not secours:
            raise RuntimeError('partition de configuration non inscriptible')
        if nom != 'acces':
            self.autres[nom] = b
            return True
        if b != self.copie:
            self.ecritures += 1
        self.copie = b
        return True


class Appli:
    def __init__(self, base, socle, depot=None):
        self.c = sqlite3.connect(base, isolation_level=None, check_same_thread=False)
        self.tables = {'comptes': sceau.Table('compte', 'nom', ('mdp', 'role'), COMPTE),
                       'connexion': sceau.Table('reglage', 'k', ('v',), REGLAGE, retenir=lambda k: k in ('oidc', 'ad'))}
        sceau.assainir(self.c, self.tables.values())
        self.c.execute(COMPTE)
        self.c.execute(REGLAGE)
        self.alertes = []

        @contextlib.contextmanager
        def tr():
            yield self.c
        self.garde = sceau.Garde(sceau.MagasinSQLite(tr, self.tables), depot or sceau.DepotSocle(socle),
                                 lambda *a: self.alertes.append(a))

    def x(self, sql, *a):
        self.c.execute(sql, a)
        self.garde.marquer()

    def comptes(self):
        return dict(self.c.execute('SELECT nom, mdp || "/" || role FROM compte').fetchall())


@pytest.fixture
def m(tmp_path):
    """Machine en service : deux comptes, une connexion d'entreprise, accès scellés, puis arrêt."""
    class M:
        base, socle = tmp_path / 'a.db', Socle()

        def demarrer(self, **k):
            a = Appli(self.base, self.socle, **k)
            a.rapport = a.garde.demarrer()
            return a

        def eteinte(self, *sqls):
            c = sqlite3.connect(self.base, isolation_level=None)
            for s in sqls:
                c.executescript(s)
            c.close()
    m = M()
    a = m.demarrer()
    assert a.rapport['etat'] == 'conforme'
    a.x("INSERT INTO compte VALUES('admin', 'bon', 'admin', 1), ('lecteur', 'l', 'reader', 1)")
    a.x("INSERT INTO reglage VALUES('oidc', 'fournisseur'), ('langue', 'fr')")
    a.garde.valider()
    a.c.close()
    return m


ATTAQUES = {
    'mot de passe': "UPDATE compte SET mdp='intrus' WHERE nom='admin'",
    'role': "UPDATE compte SET role='admin' WHERE nom='lecteur'",
    'compte ajoute': "INSERT INTO compte VALUES('intrus', 'x', 'admin', 1)",
    'compte efface': "DELETE FROM compte WHERE nom='admin'",
    'tous effaces': 'DELETE FROM compte',
    'connexion': "UPDATE reglage SET v='intrus' WHERE k='oidc'",
    'connexion ajoutee': "INSERT INTO reglage VALUES('ad', 'intrus')",
    'nom en octets': "INSERT INTO compte VALUES(X'61646D696E', 'intrus', 'admin', 1)",
    'table recreee sans cle, doublon': "DROP TABLE compte; CREATE TABLE compte(nom, mdp, role, derniere);"
                                       "INSERT INTO compte VALUES('admin','intrus','admin',1),('admin','bon','admin',1),"
                                       "('lecteur','l','reader',1)",
    'table effacee': 'DROP TABLE compte',
    'vue': "DROP TABLE compte; CREATE VIEW compte AS SELECT 'admin' AS nom, 'intrus' AS mdp, 'admin' AS role, 1 AS derniere",
    'colonne calculee': "DROP TABLE compte; CREATE TABLE compte(nom TEXT PRIMARY KEY, derniere, role TEXT,"
                        "mdp TEXT GENERATED ALWAYS AS (iif(derniere > 1, 'intrus', 'bon')) VIRTUAL);"
                        "INSERT INTO compte(nom, derniere, role) VALUES('admin', 1, 'admin'), ('lecteur', 1, 'reader')",
    'contrainte qui refuse la remise': "DROP TABLE compte; CREATE TABLE compte(nom TEXT PRIMARY KEY, mdp TEXT "
                                       "CHECK(mdp<>'bon'), role TEXT, derniere)",
    'sans rowid': "DROP TABLE compte; CREATE TABLE compte(nom TEXT PRIMARY KEY, mdp, role, derniere) WITHOUT ROWID;"
                  "INSERT INTO compte VALUES('intrus','x','admin',1)",
    'declencheur': "CREATE TRIGGER t AFTER UPDATE ON reglage BEGIN UPDATE compte SET mdp='intrus'; END;"
                   "UPDATE compte SET mdp='intrus'",
}


@pytest.mark.parametrize('nom', ATTAQUES)
def test_attaque_annulee_et_signalee(m, nom):
    m.eteinte(ATTAQUES[nom])
    a = m.demarrer()
    assert a.comptes() == {'admin': 'bon/admin', 'lecteur': 'l/reader'}
    assert dict(a.c.execute("SELECT k, v FROM reglage WHERE k IN ('oidc','ad')").fetchall()) == {'oidc': 'fournisseur'}
    assert a.rapport['etat'] == 'retabli' and a.alertes[0][:2] == ('acces-modifies', 'danger')
    assert 'bon' not in a.alertes[0][2] and 'restored' in a.alertes[0][3]                # aucune valeur dans l'alerte
    a.x("UPDATE reglage SET v='en' WHERE k='langue'")                                    # un déclencheur posé ne tourne plus
    a.garde.valider()
    assert a.comptes()['admin'] == 'bon/admin'
    a.c.close()
    assert m.demarrer().rapport['etat'] == 'conforme'                                    # réparé pour de bon


def test_reglage_ordinaire_garde(m):
    m.eteinte("UPDATE compte SET mdp='intrus'")
    assert m.demarrer().c.execute("SELECT v FROM reglage WHERE k='langue'").fetchone() == ('fr',)


def test_ancienne_base_remise_a_la_place(m):
    """Une signature des lignes accepterait cette ancienne base, valable en son temps ; la copie complète non."""
    ancienne = m.base.read_bytes()
    a = m.demarrer()
    a.x("UPDATE compte SET mdp='neuf' WHERE nom='admin'")
    a.garde.valider()
    a.c.close()
    m.base.write_bytes(ancienne)
    assert m.demarrer().comptes()['admin'] == 'neuf/admin'


def test_ecriture_hors_appli_en_marche_refusee_a_la_connexion(m):
    a = m.demarrer()
    assert a.garde.conforme('comptes', 'admin', {'mdp': 'bon', 'role': 'admin'})
    m.eteinte("UPDATE compte SET mdp='intrus' WHERE nom='admin'")
    assert not a.garde.conforme('comptes', 'admin') and a.alertes[-1][:2] == ('acces-refuse', 'danger')
    assert not a.garde.conforme('comptes', 'inconnu', {'mdp': 'x', 'role': 'admin'})
    assert a.garde.conforme('comptes', 'lecteur')


# ------------------------------------------------------------------------------------------- jamais enfermer dehors
def test_changement_normal_puis_redemarrage(m):
    a = m.demarrer()
    a.x("UPDATE compte SET mdp='neuf' WHERE nom='admin'")
    a.x("DELETE FROM compte WHERE nom='lecteur'")
    assert a.garde.conforme('comptes', 'admin')                                          # connexion juste après, scellé au besoin
    a.c.close()
    b = m.demarrer()
    assert b.rapport['etat'] == 'conforme' and b.comptes() == {'admin': 'neuf/admin'} and not b.alertes


def test_derniere_connexion_n_est_pas_un_acces(m):
    m.eteinte('UPDATE compte SET derniere=99')
    a = m.demarrer()
    assert a.rapport['etat'] == 'conforme' and a.c.execute('SELECT max(derniere) FROM compte').fetchone() == (99,)


def test_disque_systeme_neuf_adopte(m):
    m.socle.copie = None
    a = m.demarrer()
    assert a.rapport['etat'] == 'adopte' and a.alertes[0][:2] == ('acces-adoptes', 'warning')
    assert a.comptes()['admin'] == 'bon/admin' and a.garde.conforme('comptes', 'admin')
    a.c.close()
    assert m.demarrer().rapport['etat'] == 'conforme'


@pytest.mark.parametrize('copie', [b'', b'{', b'[]', b'{"format": 99, "acces": {}}', b'\xff\xfe'])
def test_copie_illisible_adopte(m, copie):
    m.socle.copie = copie
    assert m.demarrer().rapport['etat'] == 'adopte'


def test_genre_nouveau_adopte_les_autres_gardes(m):
    d = json.loads(m.socle.copie)
    del d['acces']['connexion']
    d['acces']['genre d une version suivante'] = {'x': 1}
    m.socle.copie = json.dumps(d).encode()
    m.eteinte("UPDATE compte SET mdp='intrus' WHERE nom='admin'")
    a = m.demarrer()
    assert a.rapport['modifies'] == ['comptes admin'] and a.rapport['adoptes'] == ['connexion oidc']
    assert set(json.loads(m.socle.copie)['acces']) == {'comptes', 'connexion'}


def test_copie_impossible_a_ecrire_le_changement_est_abandonne(m):
    a = m.demarrer()
    m.socle.panne = True
    a.x("UPDATE compte SET mdp='neuf' WHERE nom='admin'")
    a.x("INSERT INTO compte VALUES('autre', 'x', 'admin', 1)")
    with pytest.raises(sceau.SceauErreur) as e:
        a.garde.valider()
    assert e.value.cle == 'abandon' and 'cancelled' in e.value.message('en')
    assert a.comptes() == {'admin': 'bon/admin', 'lecteur': 'l/reader'} and a.garde.conforme('comptes', 'admin')


def test_coupure_avant_le_sceau_l_ancien_acces_revient(m):
    a = m.demarrer()
    a.x("UPDATE compte SET mdp='neuf' WHERE nom='admin'")                                 # coupure ici : jamais répondu « fait »
    a.c.close()
    assert m.demarrer().comptes()['admin'] == 'bon/admin'


def test_reset_admin_console_dans_un_autre_processus(m):
    service = m.demarrer()
    m.socle.panne = True                                                                 # disque système en lecture seule
    console = m.demarrer(depot=sceau.DepotSocle(m.socle, secours=True))
    console.x("UPDATE compte SET mdp='console' WHERE nom='admin'")
    console.garde.valider()
    assert service.garde.conforme('comptes', 'admin', {'mdp': 'console', 'role': 'admin'})
    service.x("UPDATE compte SET role='operator' WHERE nom='lecteur'")                    # abandon : ne défait pas la console
    with pytest.raises(sceau.SceauErreur):
        service.garde.valider()
    assert service.comptes() == {'admin': 'console/admin', 'lecteur': 'l/reader'}


def test_moteur_injoignable_connexions_refusees_puis_reprises(m, monkeypatch):
    m.eteinte("UPDATE compte SET mdp='intrus' WHERE nom='admin'")
    prets = []

    def appeler(op, **k):
        if not prets:
            raise OSError('moteur injoignable')
        return sceau.operation_root(m.socle, op, **k)
    a = Appli(m.base, m.socle, sceau.DepotMoteur(appeler))
    with pytest.raises(sceau.SceauErreur):
        a.garde.demarrer()
    assert a.garde.etat == 'attente' and not a.garde.conforme('comptes', 'admin')          # jamais adopté sur une erreur
    prets.append(1)
    a.garde.reessayer()
    assert a.garde.etat == 'attente'                                                       # pas plus d'un essai toutes les 5 s
    monkeypatch.setattr(sceau, 'REESSAI_S', 0)
    a.garde.reessayer()
    assert a.garde.etat == 'prete' and a.comptes()['admin'] == 'bon/admin'


def test_hors_appliance_rien_ne_change(tmp_path):
    a = Appli(tmp_path / 'b.db', None, None)
    a.garde = sceau.Garde(a.garde.magasin, None, lambda *x: a.alertes.append(x))
    a.x("INSERT INTO compte VALUES('admin', 'x', 'admin', 1)")
    assert a.garde.demarrer() == {'etat': 'inactive'} and a.garde.conforme('comptes', 'nimporte')
    a.garde.valider()
    assert not a.garde.marque and not a.alertes


def test_sans_partition_de_configuration(m):
    m.socle.partition = False
    a = m.demarrer()
    assert a.garde.etat == 'inactive' and a.alertes[0][0] == 'acces-sans-copie' and a.garde.conforme('comptes', 'admin')


@pytest.mark.parametrize('copie', [None, 3, '', '[]', '{"format":1}', '{"format":1,"acces":[]}', 'x' * (1 << 21)])
def test_moteur_root_refuse_un_contenu_invalide(copie):
    s = Socle()
    with pytest.raises(ValueError):
        sceau.operation_root(s, 'acces_sceller', copie)
    assert s.copie is None


# ------------------------------------------------------------------------------------------- middleware
def requete(app, methode='POST', chemin='/api/x', langue='fr', genre='http'):
    out = []

    async def recevoir():
        return {'type': 'http.request', 'body': b''}

    async def envoyer(m):
        out.append(m)
    asyncio.run(app({'type': genre, 'method': methode, 'path': chemin, 'headers': [(b'accept-language', langue.encode())]},
                    recevoir, envoyer))
    return out


def appli_web(a, sql=None, apres=None):
    async def app(scope, receive, send):
        if sql:
            a.x(sql)
        await send({'type': 'http.response.start', 'status': 200, 'headers': [(b'set-cookie', b's=1')]})
        await send({'type': 'http.response.body', 'body': b'ok'})
        if apres:
            a.x(apres)
    return sceau.Intercepteur(app, a.garde, libres=('/', '/sante', '/static/'))


def test_scelle_avant_la_reponse(m):
    a = m.demarrer()
    assert requete(appli_web(a, "UPDATE compte SET mdp='neuf' WHERE nom='admin'"))[0]['status'] == 200
    assert b'neuf' in m.socle.copie
    n = m.socle.ecritures
    requete(appli_web(a), 'GET')
    assert m.socle.ecritures == n
    requete(appli_web(a, apres="UPDATE compte SET mdp='encore' WHERE nom='admin'"))         # après la réponse : scellé aussi
    assert b'encore' in m.socle.copie


def test_echec_du_sceau_rend_503_sans_session(m):
    a = m.demarrer()
    m.socle.panne = True
    r = requete(appli_web(a, "UPDATE compte SET mdp='neuf' WHERE nom='admin'"), langue='en-US')
    assert r[0]['status'] == 503 and not any(k == b'set-cookie' for k, _ in r[0]['headers']) and len(r) == 2
    assert 'cancelled' in json.loads(r[1]['body'])['detail'] and a.comptes()['admin'] == 'bon/admin'


def test_requetes_refusees_tant_que_non_verifie(m):
    def appeler(op, **k):
        raise OSError('moteur injoignable')
    a = Appli(m.base, m.socle, sceau.DepotMoteur(appeler))
    app = appli_web(a)
    r = requete(app, 'GET')
    assert r[0]['status'] == 503 and json.loads(r[1]['body'])['key'] == 'sceau.attente'
    assert requete(app, 'GET', '/sante')[0]['status'] == 200 and requete(app, 'GET', '/static/a.js')[0]['status'] == 200
    assert requete(app, 'GET', '/')[0]['status'] == 200
    for p in ('/sante2', '/api/login', '/static'):             # « / » n'ouvre que la page d'accueil
        assert requete(app, 'GET', p)[0]['status'] == 503
    assert requete(app, genre='websocket')[0] == {'type': 'websocket.close', 'code': 1013}


# ------------------------------------------------------------------------------------------- clé des sessions
def test_cle_volatile(tmp_path):
    p = tmp_path / 'session.key'
    k = sceau.cle_volatile(str(p))
    assert len(k) >= 48 and sceau.cle_volatile(str(p)) == k and oct(p.stat().st_mode & 0o777) == '0o600'
    p.write_text('court')
    assert sceau.cle_volatile(str(p)) != 'court'
    p.unlink()
    (tmp_path / 'autre').write_text('x' * 60)
    p.symlink_to(tmp_path / 'autre')
    with pytest.raises(OSError):
        sceau.cle_volatile(str(p))
    assert [f.name for f in tmp_path.iterdir() if '.key.' in f.name] == []


def test_restauration_adoptee_et_dernier_recours(m):
    a = m.demarrer()
    a.c.execute("UPDATE compte SET mdp='sauvegarde' WHERE nom='admin'")
    a.garde.adopter()
    assert a.garde.conforme('comptes', 'admin') and b'sauvegarde' in m.socle.copie
    a.garde.vider()
    assert a.comptes() == {} and json.loads(m.socle.copie)['acces'] == {'comptes': {}, 'connexion': {}}
    assert a.c.execute("SELECT v FROM reglage WHERE k='langue'").fetchone() == ('fr',)


def test_fichiers_ordinaires(tmp_path):
    cible = tmp_path / 'cible'
    cible.write_text('x')
    base = tmp_path / 'base.db'
    base.symlink_to(cible)
    (tmp_path / 'base.db-wal').mkdir()
    (tmp_path / 'base.db-shm').write_text('gardé')
    sceau.fichiers_ordinaires(str(base))
    assert not base.is_symlink() and cible.read_text() == 'x'
    assert sorted(p.name for p in tmp_path.iterdir()) == ['base.db-shm', 'cible']


def test_assainir_refait_une_table_sans_cle_primaire():
    """Clé primaire retirée machine éteinte : la table est recréée, réglages qui ne sont pas des accès gardés ; intacte sinon."""
    creation = 'CREATE TABLE IF NOT EXISTS reglage(k TEXT PRIMARY KEY, v TEXT NOT NULL)'
    t = sceau.Table('reglage', 'k', ('v',), creation, retenir=lambda k: k == 'admin')
    c = sqlite3.connect(':memory:', isolation_level=None)
    c.executescript("CREATE TABLE reglage(k, v); INSERT INTO reglage VALUES('admin', 'x'), ('theme', 'clair')")
    sceau.assainir(c, [t])
    c.execute("INSERT INTO reglage VALUES('theme', 'sombre') ON CONFLICT(k) DO UPDATE SET v=excluded.v")
    assert c.execute('SELECT * FROM reglage').fetchall() == [('theme', 'sombre')]
    c.execute("INSERT INTO reglage VALUES('admin', 'y')")
    sceau.assainir(c, [t])
    assert len(c.execute('SELECT * FROM reglage').fetchall()) == 2


def test_changement_annonce_avant_d_etre_ecrit():
    """Fichiers d'un cluster : la copie d'abord. Une coupure avant l'écriture se termine au démarrage."""
    s, place, alertes = Socle(), {'ha.json': 'a'}, []

    def garde():
        def remettre(v):
            place.clear()
            place.update(v)
        g = sceau.Garde(sceau.MagasinSQLite(None, {}, {'cluster': (lambda: dict(place), remettre)}), sceau.DepotSocle(s),
                        lambda *a: alertes.append(a), {'retabli': ('cluster remis : {detail}', 'cluster restored: {detail}')})
        g.demarrer()
        return g
    g = garde()
    g.annoncer('cluster', 'ha.key', 'cle')                             # coupure ici : fichier jamais écrit
    alertes.clear()
    g = garde()
    assert place == {'ha.json': 'a', 'ha.key': 'cle'} and alertes[0][2].startswith('cluster remis')
    g.annoncer('cluster', 'ha.key')
    del place['ha.key']
    alertes.clear()
    garde()
    assert place == {'ha.json': 'a'} and alertes == []


def test_console_pendant_un_scellement_du_service(tmp_path):
    """Service : base lue, puis reset-admin complet en console, puis scellement de la lecture d'avant : la copie finale est
    celle de la base (sinon l'ancien compte reviendrait au redémarrage)."""
    s, base = Socle(), str(tmp_path / 'b.sqlite')
    a = Appli(base, s)
    a.garde.demarrer()
    a.x("INSERT INTO compte VALUES('chef', 'vieux', 'admin', 0)")
    a.garde.valider()
    vrai, fait = a.garde.magasin.lire, []

    def lire():
        r = vrai()
        if not fait:
            fait.append(1)
            b = Appli(base, s)
            b.garde.demarrer()
            b.x('DELETE FROM compte')
            b.garde.valider(abandonner=False)
        return r
    a.garde.magasin.lire = lire
    a.garde.marquer()
    a.garde.valider()
    assert sceau.lire_document(s.copie)['comptes'] == {}


def test_console_attend_le_scellement_du_service(tmp_path):
    """Changement écrit par le service, pas encore scellé : la console attend au lieu de l'annuler."""
    import threading
    s, base = Socle(), str(tmp_path / 'b.sqlite')
    a = Appli(base, s)
    a.garde.demarrer()
    a.x("INSERT INTO compte VALUES('chef', 'neuf', 'admin', 0)")
    t = threading.Timer(0.2, a.garde.valider)
    t.start()
    b = Appli(base, s)
    b.garde.demarrer(patience=5)
    t.join()
    assert b.comptes() == {'chef': 'neuf/admin'} and b.alertes == []
    a.c.execute("UPDATE compte SET mdp='intrus'")                     # jamais scellé : remis après le délai
    b.garde.demarrer(patience=0.2)
    assert b.comptes() == {'chef': 'neuf/admin'} and b.alertes[-1][0] == 'acces-modifies'
