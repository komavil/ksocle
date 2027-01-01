# SPDX-License-Identifier: AGPL-3.0-or-later
"""ksocle.appliance.page branché sur une vraie administration, moteur root joué par un socket : alertes du moteur reprises dans la page
Alertes et l'e-mail, certificat HTTPS relayé."""
import json
import socketserver
import threading

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from ksocle.admin import Appli, Socle
from ksocle.appliance import page

DANGER = {'niveau': 'danger', 'ts': 1, 'titre': 'Intégrité en échec', 'titre_en': 'Integrity failed', 'message': 'bloc 3\nlu {faux}', 'message_en': 'block 3\nread {wrong}'}
AVIS = {'niveau': 'warning', 'ts': 1, 'titre': 'Publication ancienne', 'titre_en': 'Old publication', 'message': '90 jours', 'message_en': '90 days'}


@pytest.fixture
def banc(tmp_path, monkeypatch):
    """(socle, client, alertes du moteur, requêtes reçues, e-mails envoyés)."""
    alertes, recues, mails = {}, [], []

    class G(socketserver.StreamRequestHandler):
        def handle(self):
            r = json.loads(self.rfile.readline())
            recues.append(r)
            if 'panne' in alertes:
                return
            self.wfile.write(json.dumps({'ok': True, 'result': alertes if r['action'] == 'alertes' else {'change': True}}).encode() + b'\n')
    sock = str(tmp_path / 's.sock')
    srv = socketserver.ThreadingUnixStreamServer(sock, G)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    monkeypatch.setenv('ESSAI_SOCLE_SOCK', sock)
    (tmp_path / 'd').mkdir()
    s = Socle(Appli(nom='essai', version='0.0.1', donnees=tmp_path / 'd', base=tmp_path / 'd' / 'essai.sqlite', cle_passerelle='cle-test'))
    app = FastAPI()
    s.installer(app)
    page.installer(app, s, 'essai')
    monkeypatch.setattr(s.alertes, 'envoyer', lambda sujet, texte, c=None: mails.append(sujet))
    s.alertes.poser({'actif': True, 'serveur': 'mail.exemple.lan', 'destinataires': ['a@exemple.fr']})
    yield s, app, alertes, recues, mails
    srv.shutdown()
    srv.server_close()


def problemes(s):
    s.alertes.tour()
    return {p['cle']: p for p in s.alertes.problemes() if p['code'].startswith('immuable')}


def test_alertes_du_moteur_dans_la_page_alertes(banc):
    s, _, alertes, _, mails = banc
    assert problemes(s) == {}
    alertes.update({'socle-integrite': DANGER, 'socle-publication-ancienne': AVIS, 'x-note': {**AVIS, 'niveau': 'info'}})
    p = problemes(s)
    assert {k: v['niveau'] for k, v in p.items()} == {'immuable-socle-integrite-danger': 'crit', 'immuable-socle-publication-ancienne-warning': 'warn'}
    d = p['immuable-socle-integrite-danger']
    assert d['titre_fr'] == 'Intégrité en échec : bloc 3 lu {faux}' and d['titre_en'] == 'Integrity failed: block 3 read {wrong}'
    assert sorted(mails) == ['Intégrité en échec : bloc 3 lu {faux}', 'Publication ancienne : 90 jours']


def test_alerte_demandee_dans_sa_langue_d_origine(banc):
    """La tâche de fond n'a pas de langue d'interface : le moteur traduirait « message », et la page française dirait de l'anglais."""
    s, _, alertes, recues, _ = banc
    alertes['socle-sante'] = AVIS
    problemes(s)
    assert {r['langue'] for r in recues if r['action'] == 'alertes'} == {'fr'}


def test_alerte_repetee_un_seul_courriel_aggravee_un_autre(banc):
    s, _, alertes, _, mails = banc
    alertes['socle-sante'] = AVIS
    problemes(s)
    alertes['socle-sante'] = {**AVIS, 'ts': 2, 'message': '91 jours'}
    assert problemes(s)['immuable-socle-sante-warning']['titre_fr'].endswith('91 jours') and len(mails) == 1
    alertes['socle-sante'] = {**AVIS, 'niveau': 'danger'}
    assert list(problemes(s)) == ['immuable-socle-sante-danger'] and len(mails) == 2
    alertes.clear()
    assert problemes(s) == {}


def test_moteur_muet(banc):
    """Une fois : il redémarre, rien ne change ; deux : signalé, les alertes connues restent ; de retour : levé."""
    s, _, alertes, _, mails = banc
    alertes['socle-sante'] = AVIS
    problemes(s)
    alertes['panne'] = True
    assert list(problemes(s)) == ['immuable-socle-sante-warning'] and len(mails) == 1
    assert problemes(s)['immuable-moteur']['niveau'] == 'crit' and set(problemes(s)) == {'immuable-moteur', 'immuable-socle-sante-warning'} and len(mails) == 2
    del alertes['panne']
    assert list(problemes(s)) == ['immuable-socle-sante-warning'] and len(mails) == 2


def test_hors_appliance_rien():
    assert page.relais_alertes(page.Moteur(''))() == []


def test_certificat_relaye_sans_la_cle_dans_l_audit(banc):
    s, app, _, recues, _ = banc
    c = TestClient(app, base_url='https://testserver', headers={'X-Requested-With': 'essai', 'X-Essai-Cle': 'cle-test'})
    conf = {'machine': 'm', 'secret': 'motdepasse'}
    r = c.post('/api/v1/immuable/certificat', json={**conf, 'certificat': 'CRT', 'cle': 'CLE-PRIVEE'})
    assert r.status_code == 200 and r.json() == {'change': True}, r.text
    assert recues[-1]['action'] == 'certificat_importer' and recues[-1]['args']['cle'] == 'CLE-PRIVEE' and recues[-1]['args']['confirmation']['secret'] == 'motdepasse'
    assert c.post('/api/v1/immuable/certificat/autosigne', json=conf).status_code == 200 and recues[-1]['action'] == 'certificat_refaire'
    assert c.get('/api/v1/immuable/certificat').status_code == 200 and recues[-1]['action'] == 'certificat_lire'
    a = json.dumps(s.audit.lister(), default=str)
    assert 'immuable.certificat.importer' in a and 'immuable.certificat.refaire' in a and 'CLE-PRIVEE' not in a and 'motdepasse' not in a


@pytest.fixture
def client(banc):
    return TestClient(banc[1], base_url='https://testserver', headers={'X-Requested-With': 'essai', 'X-Essai-Cle': 'cle-test', 'Accept-Language': 'fr'})


def test_moteur_arrete_n_est_pas_hors_appliance(banc, client, monkeypatch):
    """Prise absente : la machine reste une appliance. Dit par 503 et par une alerte, page Sécurité lisible."""
    s, app, _, _, _ = banc
    assert client.get('/api/v1/immuable').json()['actif'] is True
    monkeypatch.setattr(page.socket.socket, 'connect', lambda *a: (_ for _ in ()).throw(FileNotFoundError(2, 'absente')))
    for r in (client.get('/api/v1/immuable'), client.get('/api/v1/immuable/acces'), client.post('/api/v1/immuable/eteindre', json={})):
        assert r.status_code == 503 and r.headers['Retry-After'] == '10' and 'injoignable' in r.text
    assert s.securite.socle() is None
    problemes(s)
    assert problemes(s)['immuable-moteur']['niveau'] == 'crit'


def test_hors_appliance_page_masquee(tmp_path, monkeypatch):
    monkeypatch.delenv('ESSAI_SOCLE_SOCK', raising=False)
    s = Socle(Appli(nom='essai', version='0.0.1', donnees=tmp_path, base=tmp_path / 'essai.sqlite', cle_passerelle='cle-test'))
    app = FastAPI()
    s.installer(app)
    page.installer(app, s, 'essai')
    c = TestClient(app, base_url='https://testserver', headers={'X-Requested-With': 'essai', 'X-Essai-Cle': 'cle-test'})
    assert c.get('/api/v1/immuable').json() == {'actif': False} and c.post('/api/v1/immuable/eteindre', json={}).status_code == 404


def test_action_propre_seulement_si_ouverte_a_la_page(banc, client, monkeypatch):
    _, _, _, recues, _ = banc
    vrai = page.Moteur.appeler
    monkeypatch.setattr(page.Moteur, 'appeler', lambda self, a, **k: {'propres': ['jeton_lire']} if a == 'etat' else vrai(self, a, **k))
    conf = {'machine': 'm', 'secret': 'motdepasse'}
    assert client.post('/api/v1/immuable/propre/jeton_lire', json=conf).status_code == 200
    assert recues[-1]['action'] == 'jeton_lire' and recues[-1]['args']['confirmation']['secret'] == 'motdepasse'
    n = len(recues)
    for a in ('listes_enregistrer', 'certificat_reprendre', 'eteindre', 'etat'):
        assert client.post(f'/api/v1/immuable/propre/{a}', json=conf).status_code == 404
    assert len(recues) == n
    client.headers.pop('X-Essai-Cle')
    assert client.post('/api/v1/immuable/propre/jeton_lire', json=conf).status_code == 401 and len(recues) == n


def test_extinction_relayee(banc, client):
    s, _, _, recues, _ = banc
    for forcer in (False, True):
        assert client.post('/api/v1/immuable/eteindre', json={'machine': 'm', 'secret': 'motdepasse', 'forcer': forcer}).status_code == 200
        assert recues[-1]['action'] == 'eteindre' and recues[-1]['args']['forcer'] is forcer
    a = json.dumps(s.audit.lister(), default=str)
    assert 'immuable.eteindre' in a and 'motdepasse' not in a


def test_refus_passager_dit_quand_reessayer(banc, client):
    from ksocle.admin.messages import Refus

    @banc[1].get('/api/v1/passager/{code}')
    async def f(code: int):
        raise Refus(code, 'auth.requis')
    assert client.get('/api/v1/passager/503').headers['Retry-After'] == '60'
    assert 'Retry-After' not in client.get('/api/v1/passager/409').headers
