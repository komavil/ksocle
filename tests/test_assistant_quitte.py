# SPDX-License-Identifier: AGPL-3.0-or-later
"""Assistant de premier démarrage quitté à l'étape de double authentification : le choix est redemandé à la connexion suivante,
jamais fait à la place de la personne. Progression reprise par l'assistant de configuration."""
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from ksocle.admin import Appli, Socle
from ksocle.admin.acces import totp_a

H = {'X-Requested-With': 'essai', 'X-Langue': 'fr'}
MDP = 'un-mot-de-passe-long'


@pytest.fixture
def quitte(tmp_path):
    """Assistant quitté une fois le compte créé, double authentification demandée : (socle, client, session de l'assistant)."""
    s = Socle(Appli('essai', '1.0.0', tmp_path, tmp_path / 'e.db'))
    app = FastAPI()
    s.installer(app)
    c = TestClient(app, base_url='https://essai.exemple', headers=H)
    yield s, c, commencer(s, c)
    s.stock.fermer()


def commencer(s, c, totp=True):
    session = c.post('/api/v1/setup/start', json={'code': s.acces.code_enrolement()}).json()['session']
    r = c.post('/api/v1/setup/account', json={'session': session, 'username': 'chef', 'password': MDP, 'confirmation': MDP, 'totp': totp})
    assert r.status_code == 200, r.text
    return session


def login(c):
    r = c.post('/api/v1/auth/login', json={'username': 'chef', 'password': MDP})
    assert r.status_code == 200, r.text
    return r.json()


def etat(s):
    return tuple(s.stock.lire('SELECT totp_etat, totp_secret FROM socle_comptes')[0])


def test_choix_redemande_et_aucune_session_avant(quitte):
    s, c, _ = quitte
    r = login(c)
    assert r['etape'] == 'totp_enrolement' and r['facultatif'] is True and r['totp_secret']
    assert c.get('/api/v1/me').status_code == 401
    assert login(c)['etape'] == 'totp_enrolement'                 # encore quitté : encore demandé


def test_activer_a_la_connexion(quitte):
    s, c, _ = quitte
    r = login(c)
    assert c.post('/api/v1/auth/totp', json={'ticket': r['ticket'], 'code': '000000'}).status_code == 401
    assert c.post('/api/v1/auth/totp', json={'ticket': r['ticket'], 'code': totp_a(r['totp_secret'], int(time.time()))}).status_code == 200
    assert etat(s) == ('on', r['totp_secret']) and c.get('/api/v1/me').json()['totp'] is True


def test_continuer_sans_a_la_connexion(quitte):
    s, c, _ = quitte
    t = login(c)['ticket']
    assert c.post('/api/v1/auth/totp', json={'ticket': t, 'sans': 'oui'}).status_code == 401        # pas un vrai choix
    assert c.post('/api/v1/auth/totp', json={'ticket': t, 'sans': True}).status_code == 200
    assert etat(s) == ('off', None) and 'etape' not in login(c)
    assert [e['acteur'] for e in s.audit.lister()['entrees'] if e['action'] == 'account.totp_sans'] == ['chef']
    p = c.get('/api/v1/setup/progress').json()
    assert p['faits'] == 1 and p['courant'] == 'oidc'             # la connexion centralisée n'a pas été montrée


def test_continuer_sans_refuse_quand_un_administrateur_l_exige(quitte):
    s, c, _ = quitte
    s.acces.reinit_totp('chef')
    r = login(c)
    assert r['facultatif'] is False
    assert c.post('/api/v1/auth/totp', json={'ticket': r['ticket'], 'sans': True}).status_code == 403
    assert etat(s)[0] == 'pending' and c.get('/api/v1/me').status_code == 401


def test_ticket_d_avant_sans_effet_sur_une_exigence(quitte):
    s, c, _ = quitte
    t = login(c)['ticket']
    s.acces.reinit_totp('chef')
    assert c.post('/api/v1/auth/totp', json={'ticket': t, 'sans': True}).status_code == 401 and etat(s)[0] == 'pending'


def test_choix_dans_l_assistant(quitte):
    s, c, session = quitte
    assert c.post('/api/v1/setup/finish', json={'session': session}).status_code == 401            # pas de fin sans choix
    assert c.post('/api/v1/setup/totp', json={'session': session, 'sans': True}).status_code == 200
    assert c.post('/api/v1/setup/finish', json={'session': session}).status_code == 200 and etat(s) == ('off', None)
    p = c.get('/api/v1/setup/progress').json()
    assert p['faits'] == 2 and p['courant'] == 'sauvegarde'       # compte fait, connexion centralisée passée


def test_case_decochee_rien_a_redemander(tmp_path):
    s = Socle(Appli('essai', '1.0.0', tmp_path, tmp_path / 'e.db'))
    app = FastAPI()
    s.installer(app)
    c = TestClient(app, base_url='https://essai.exemple', headers=H)
    commencer(s, c, totp=False)
    assert etat(s)[0] == 'off' and 'etape' not in login(c)
    s.stock.fermer()


def test_mot_de_passe_initial_absent_sur_l_appliance_sans_bruit(tmp_path, caplog):
    for appliance, lignes in ((True, 0), (False, 1)):
        d = tmp_path / str(appliance)
        d.mkdir()
        caplog.clear()
        s = Socle(Appli('essai', '1.0.0', d, d / 'e.db', admin_password_file=str(d / 'absent'), appliance=appliance))
        assert sum('absent' in x.getMessage() and 'missing' in x.getMessage() for x in caplog.records) == lignes
        s.stock.fermer()


def test_bibliotheques_d_oidc_chargees_a_l_usage():
    """Service plus vite prêt au démarrage : httpx, jwt et yaml ne se chargent qu'à leur première utilisation."""
    r = subprocess.run([sys.executable, '-c', 'import json, sys, ksocle.admin as a; from ksocle.admin import acces, config\n'
                        'av = [m for m in ("httpx._client", "jwt.algorithms", "yaml.reader") if m in sys.modules]\n'
                        'acces.httpx.Client; acces.jwt.PyJWKSet; config.yaml.safe_load("a: 1")\n'
                        'print(json.dumps([av, all(m in sys.modules for m in ("httpx._client", "jwt.algorithms", "yaml.reader"))]))'],
                       capture_output=True, text=True, env={**os.environ, 'PYTHONPATH': str(Path(__file__).parents[1])})
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout) == [[], True]


def test_bibliotheque_absente_dite_au_demarrage():
    from ksocle import paresse
    with pytest.raises(ModuleNotFoundError):
        paresse.module('module_qui_n_existe_pas')


def etape_acces(s):
    return next(e for e in s.assistant.etat()['etapes'] if e['id'] == 'acces')


def test_etape_acces_faite_sans_l_assistant_de_premier_demarrage(tmp_path):
    """Compte venu de l'OVF : la pastille restait à 0/5 alors que le compte et sa double authentification étaient là."""
    from ksocle.assistant import Assistant
    s = Socle(Appli('essai', '1.0.0', tmp_path, tmp_path / 'e.db'))
    try:
        assert not etape_acces(s)['fait']                                     # aucun compte
        for totp, fait in (('pending', False), ('choix', False), ('off', True), ('on', True)):
            s.stock.ecrire('DELETE FROM socle_comptes')
            s.stock.ecrire("INSERT INTO socle_comptes(utilisateur, hash, role, totp_etat, cree, origine) VALUES ('chef', 'x', 'admin', ?, 0, 'ovf')", (totp,))
            assert etape_acces(s)['fait'] is fait, totp
        assert s.assistant.etat()['faits'] == 1 and etape_acces(s)['auto']
        s.stock.ecrire("INSERT INTO socle_comptes(utilisateur, hash, role, totp_etat, cree) VALUES ('autre', 'x', 'admin', 'pending', 0)")
        assert not etape_acces(s)['fait']                                     # un administrateur sans la sienne
        s.stock.ecrire("UPDATE socle_comptes SET role='lecture' WHERE utilisateur='autre'")
        s.etapes_assistant(Assistant.communes('reseau', 'acces'))             # étapes choisies par l'appli : même contrôle
        assert etape_acces(s)['fait']
    finally:
        s.stock.fermer()
