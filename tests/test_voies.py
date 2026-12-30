# SPDX-License-Identifier: AGPL-3.0-or-later
"""Mise en service d'une mise à jour sans vrai redémarrage : routes communes (ksocle/admin/voies.py), moteur root simulé.
Droits, jeton d'API refusé, confirmation exigée et bornée, première relance directe du noyau, travail en cours, audit."""
import threading

import pytest
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient

from ksocle.admin import Appli, Socle, voies
from ksocle.admin.acces import Identite

H = {'X-Requested-With': 'essai'}
MDP = 'un-mot-de-passe-long'
PREUVE = {'machine': 'exemple-01', 'secret': 'mot-de-passe-appliance'}
ACTIVER = PREUVE | {'voie': 'services'}
U = voies.CHEMINS


class Moteur:
    """Vérifie la confirmation, comme le moteur root."""

    def __init__(self):
        self.appels, self.occupe, self.materiel, self.tient, self.entre = [], [], None, None, threading.Event()

    def __call__(self, action, **a):
        self.appels.append((action, a))
        if action == 'voie_etat':
            return {'attente': None, 'kexec_materiel': self.materiel, 'occupe': self.occupe}
        if action == 'voie_decision':
            if self.tient:
                self.entre.set()
                self.tient.wait(10)
            return {'voie': a['voie'] or 'services', 'raison': 'x', 'ecartees': []}
        c = a['confirmation']
        if (c['machine'], c['secret']) != ('exemple-01', 'mot-de-passe-appliance'):
            raise HTTPException(409, 'confirmation refusée')
        if action == 'redemarrage_complet' and self.occupe and not a['forcer']:
            raise HTTPException(409, 'collecte en cours : le redémarrage complet l\'interromprait (à confirmer)')
        return {'reglages': {'voies': a['reglages']['voies']}} if action == 'reglages_ecrire' else {'id': 'x'}


@pytest.fixture
def banc(tmp_path):
    socle, app, m = Socle(Appli('essai', '1.0.0', tmp_path, tmp_path / 'e.db')), FastAPI(), Moteur()
    voies.installer(app, socle, m)
    socle.installer(app)
    for nom, role in (('patron', 'admin'), ('exploit', 'operator')):
        socle.acces.creer_local(nom, MDP, role, False)

    def client(nom='patron'):
        c = TestClient(app, base_url='https://testserver', headers=H)
        r = c.post('/api/v1/auth/login', json={'username': nom, 'password': MDP, 'utilisateur': nom, 'mot_de_passe': MDP})
        assert r.status_code == 200, r.text
        return c
    return socle, m, client


CORPS = {'decision': {}, 'activer': ACTIVER, 'redemarrage': PREUVE, 'reglages': {'voies': {'kexec': False}} | PREUVE}


def appeler(c, cle, corps=None, **k):
    return c.request(voies.METHODES[cle], U[cle], json=None if cle == 'etat' else CORPS[cle] if corps is None else corps, **k)


@pytest.mark.parametrize('cle', list(U))
def test_administrateur_seulement_et_jamais_un_jeton(banc, cle):
    socle, m, client = banc
    anonyme = client()
    anonyme.cookies.clear()
    assert appeler(anonyme, cle).status_code == 401
    assert appeler(client('exploit'), cle).status_code == 403
    patron = client()
    jeton = socle.acces.creer_jeton(Identite('patron', 'admin', 'local'), 'robot', 'admin', None)
    texte = jeton.get('valeur') or jeton['jeton']
    robot = TestClient(patron.app, base_url='https://testserver', headers={'Authorization': f'Bearer {texte}'})
    r = appeler(robot, cle)
    assert r.status_code == 403 and r.json()['key'] == 'auth.humain_requis'
    assert m.appels == []
    assert appeler(patron, cle).status_code == 200


@pytest.mark.parametrize('cle', ['activer', 'redemarrage', 'reglages'])
@pytest.mark.parametrize('manque', [{'machine': ''}, {'secret': ''}, {'secret': None}, {'machine': 3}, {'secret': 'x' * 257}])
def test_confirmation_exigee_par_le_serveur(banc, cle, manque):
    _, m, client = banc
    r = appeler(client(), cle, CORPS[cle] | manque)
    assert r.status_code == 400 and r.json()['key'] == 'voie.confirmation' and m.appels == []


def test_confirmation_fausse_refusee_bornee_et_tracee(banc):
    socle, m, client = banc
    c = client()
    for _ in range(voies.ESSAIS_MAX):
        assert appeler(c, 'activer', ACTIVER | {'secret': 'faux-secret'}).status_code == 409
    n = len(m.appels)
    r = appeler(c, 'activer')
    assert r.status_code == 429 and len(m.appels) == n
    assert appeler(c, 'redemarrage').status_code == 200            # issue de secours : compteur à part
    lignes = str(socle.audit.lister())
    assert 'immuable.maj.activer' in lignes and 'echec' in lignes and 'faux-secret' not in lignes


def test_confirmation_juste_remet_le_compteur(banc):
    _, _, client = banc
    c = client()
    for _ in range(3):
        for _ in range(voies.ESSAIS_MAX - 1):
            appeler(c, 'activer', ACTIVER | {'secret': 'faux'})
        assert appeler(c, 'activer').status_code == 200


def test_voie_toujours_nommee(banc):
    """Sans voie, le moteur pourrait prendre une relance directe du noyau jamais essayée ici, ou une voie jamais montrée."""
    _, m, client = banc
    c = client()
    for v in ({}, {'voie': None}, {'voie': ''}):
        r = appeler(c, 'activer', PREUVE | v)
        assert r.status_code == 400 and r.json()['key'] == 'voie.inconnue'
    assert m.appels == []


def test_panne_imprevue_tracee(banc, monkeypatch):
    socle, m, client = banc
    c = client()

    def panne(*a, **k):
        raise TimeoutError('détail interne')
    monkeypatch.setattr(Moteur, '__call__', panne)
    with pytest.raises(TimeoutError):
        appeler(c, 'redemarrage')
    lignes = str(socle.audit.lister())
    assert 'immuable.redemarrage' in lignes and 'TimeoutError' in lignes and 'détail interne' not in lignes


def test_etat_dit_le_demarrage(banc):
    _, _, client = banc
    e = appeler(client(), 'etat').json()
    assert len(e['boot_id']) == 36 and e['demarre_ts'] > 0 and e['occupe'] == []


def test_releves_partages_quand_le_moteur_est_lent(tmp_path):
    """L'écran abandonne après 8 s et redemande : un moteur bloqué ne reçoit qu'un appel, pas un par relevé."""
    import asyncio
    import types
    recus, porte = [], None

    async def lent(action, **a):
        recus.append(action)
        await porte.wait()
        return {'occupe': []}
    app = FastAPI()
    socle = Socle(Appli('essai', '1.0.0', tmp_path, tmp_path / 'r.db'))
    voies.installer(app, socle, lent)
    route = next(r.endpoint for r in app.routes if getattr(r, 'path', '') == U['etat'])
    req = types.SimpleNamespace(state=types.SimpleNamespace(identite=types.SimpleNamespace(utilisateur='p', methode='local')), client=None)

    async def essai():
        nonlocal porte
        porte = asyncio.Event()
        ts = [asyncio.create_task(route(req)) for _ in range(6)]
        await asyncio.sleep(0)
        await asyncio.sleep(0)
        ts[0].cancel()                                              # le premier client part : les autres gardent leur réponse
        await asyncio.sleep(0)
        assert recus == ['voie_etat']
        porte.set()
        r = await asyncio.gather(*ts, return_exceptions=True)
        assert all(x['occupe'] == [] for x in r[1:])
        await route(req)
        assert len(recus) == 2                                      # jamais une réponse gardée d'avant
    asyncio.run(essai())


def test_releve_partage_par_langue_et_jamais_d_avant_une_action(tmp_path, monkeypatch):
    import asyncio
    import types
    recus, porte, lg = [], None, 'fr'
    monkeypatch.setattr(voies, 'langue', lambda: lg)

    async def moteur(action, **a):
        if action == 'voie_etat':
            recus.append(lg)
            n = len(recus)
            await porte.wait()
            return {'n': n}
        return {'id': 'x'}
    app = FastAPI()
    voies.installer(app, Socle(Appli('essai', '1.0.0', tmp_path, tmp_path / 'r.db')), moteur)
    routes = {r.path: r.endpoint for r in app.routes if hasattr(r, 'endpoint')}

    async def corps():
        return ACTIVER
    req = types.SimpleNamespace(state=types.SimpleNamespace(identite=types.SimpleNamespace(utilisateur='p', methode='local')), client=None, json=corps)

    async def essai():
        nonlocal porte, lg
        porte, ts = asyncio.Event(), []
        for lg in ('fr', 'en', 'fr'):
            ts.append(asyncio.create_task(routes[U['etat']](req)))
            await asyncio.sleep(0)
            await asyncio.sleep(0)
        assert recus == ['fr', 'en']
        await routes[U['activer']](req)
        ts.append(asyncio.create_task(routes[U['etat']](req)))
        await asyncio.sleep(0)
        await asyncio.sleep(0)
        assert recus == ['fr', 'en', 'fr']
        porte.set()
        assert [(await x)['n'] for x in ts] == [1, 2, 1, 3]
    asyncio.run(essai())


def test_premiere_relance_directe_du_noyau(banc):
    _, m, client = banc
    c = client()
    for premiere in ({}, {'premiere': 'oui'}, {'premiere': 1}):
        r = appeler(c, 'activer', PREUVE | {'voie': 'kexec'} | premiere)
        assert r.status_code == 409 and r.json()['key'] == 'voie.kexec_premiere'
    m.materiel = 'echec'
    assert appeler(c, 'activer', PREUVE | {'voie': 'kexec'}).status_code == 409
    assert not [a for a, _ in m.appels if a == 'maj_activer']
    assert appeler(c, 'activer', PREUVE | {'voie': 'kexec', 'premiere': True}).status_code == 200
    m.materiel = 'ok'
    assert appeler(c, 'activer', PREUVE | {'voie': 'kexec'}).status_code == 200


def test_travail_en_cours_demande_de_forcer(banc):
    _, m, client = banc
    m.occupe = ['collecte en cours']
    c = client()
    r = appeler(c, 'redemarrage')
    assert r.status_code == 409 and 'collecte en cours' in r.json()['detail']
    assert appeler(c, 'redemarrage', PREUVE | {'forcer': 'oui'}).status_code == 409
    assert appeler(c, 'redemarrage', PREUVE | {'forcer': True}).status_code == 200
    assert m.appels[-1][1]['forcer'] is True


@pytest.mark.parametrize('cle, corps, cle_msg', [
    ('decision', {'voie': 'rapide'}, 'voie.inconnue'), ('activer', PREUVE | {'voie': ['services']}, 'voie.inconnue'), ('decision', [], 'voie.corps'),
    ('reglages', PREUVE | {'voies': {}}, 'voie.reglages'), ('reglages', PREUVE | {'voies': {'complet': False}}, 'voie.reglages'),
    ('reglages', PREUVE | {'voies': {'kexec': 1}}, 'voie.reglages'), ('reglages', PREUVE | {'voies': {'integrite': {'actif': False}}}, 'voie.reglages')])
def test_demande_mal_faite(banc, cle, corps, cle_msg):
    _, m, client = banc
    r = appeler(client(), cle, corps)
    assert r.status_code == 400 and r.json()['key'] == cle_msg and m.appels == []


def test_une_seule_relecture_a_la_fois(banc):
    _, m, client = banc
    m.tient, c, rep = threading.Event(), client(), []
    f = threading.Thread(target=lambda: rep.append(appeler(client(), 'decision').status_code))
    f.start()
    assert m.entre.wait(10)
    r = appeler(c, 'decision')
    assert r.status_code == 409 and r.json()['key'] == 'voie.lecture_en_cours'
    assert appeler(c, 'etat').status_code == 200                    # la progression reste lisible
    m.tient.set()
    f.join(10)
    assert rep == [200] and appeler(c, 'decision').status_code == 200


def test_hors_appliance_et_chemins_de_l_appli(tmp_path):
    socle, app = Socle(Appli('essai', '1.0.0', tmp_path, tmp_path / 'e.db')), FastAPI()

    async def moteur(action, **a):
        return {'action': action, 'compte': (a.get('confirmation') or {}).get('utilisateur')}
    la = [True]
    voies.installer(app, socle, moteur, actif=lambda: la[0], chemins={'etat': '/api/v1/x/activation', 'activer': '/api/v1/x/activate'}, utilisateur='admin')
    socle.installer(app)
    socle.acces.creer_local('patron', MDP, 'admin', False)
    c = TestClient(app, base_url='https://testserver', headers=H)
    c.post('/api/v1/auth/login', json={'username': 'patron', 'password': MDP, 'utilisateur': 'patron', 'mot_de_passe': MDP})
    assert c.get('/api/v1/x/activation').json()['action'] == 'voie_etat'
    assert c.post('/api/v1/x/activate', json=ACTIVER).json()['compte'] == 'admin'
    la[0] = False
    assert c.get('/api/v1/x/activation').status_code == 404
    with pytest.raises(ValueError):
        voies.installer(FastAPI(), socle, moteur, chemins={'autre': '/x'})
