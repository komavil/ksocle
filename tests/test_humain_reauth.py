# SPDX-License-Identifier: AGPL-3.0-or-later
"""ksocle 0.5.2 — défauts relevés par la revue de sécurité de kuvago 0.1.0 (docs/securite/0.1.0.md de kuvago),
corrigés à la source :
1. ré-authentification pour chaque façon de se connecter (local, AD, OIDC, passerelle, jeton), plus seulement local ;
2. jetons d'API exclus des routes d'accès (comptes, SSO, jetons), de sauvegarde et d'import de configuration
   (KV-ATK-01, KV-ATK-06) ;
3. `secrets/session.key` hors des sauvegardes .kbak, effacée (donc régénérée) à la restauration (KV-ATK-06)."""
import json
from pathlib import Path

import pytest

pytest.importorskip('fastapi')
pytest.importorskip('httpx')

from ksocle.admin import Appli, Identite, Refus, Socle, restauration_au_demarrage  # noqa: E402
from ksocle.admin import sauvegarde as sv  # noqa: E402

H = {'X-Essai-Cle': 'cle-test', 'X-Requested-With': 'essai'}
X = {'X-Requested-With': 'essai'}
MDP = 'un-long-mot-de-passe'
PHRASE = 'phrase-de-passe-du-test-052'


def _socle(d: Path, **k):
    from fastapi import FastAPI
    d.mkdir(parents=True, exist_ok=True)
    restauration_au_demarrage(d)
    socle = Socle(Appli(nom='essai', version='1.2.0', donnees=d, base=d / 'essai.sqlite', cle_passerelle='cle-test',
                        **k))
    socle.sauvegarde.quitter = lambda: None
    app = FastAPI()
    socle.installer(app)
    return app, socle


def _jeton(c, role='admin'):
    r = c.post('/api/v1/access/tokens', json={'name': f'j-{role}', 'role': role, 'days': 1}, headers=H)
    assert r.status_code == 200, r.text
    return {'Authorization': 'Bearer ' + r.json()['valeur']}


# ---------------------------------------------------------------------- 2. jetons d'API : gestes humains
@pytest.mark.parametrize('methode, chemin, corps', [
    ('GET', '/api/v1/access', None),
    ('GET', '/api/v1/access/local', None),
    ('POST', '/api/v1/access/local', {'username': 'pirate', 'password': MDP, 'confirmation': MDP, 'role': 'admin'}),
    ('POST', '/api/v1/access/local/', {'username': 'pirate', 'password': MDP, 'confirmation': MDP, 'role': 'admin'}),
    ('PATCH', '/api/v1/access/local/compte-test', {'role': 'admin'}),
    ('POST', '/api/v1/access/local/compte-test/totp/reset', {}),
    ('DELETE', '/api/v1/access/local/compte-test', {}),
    ('GET', '/api/v1/access/tokens', None),
    ('POST', '/api/v1/access/tokens', {'name': 'autre', 'role': 'admin', 'days': 1}),
    ('PUT', '/api/v1/access/oidc', {'actif': False}),
    ('PUT', '/api/v1/access/ad', {'actif': False}),
    ('POST', '/api/v1/access/sessions/close', {}),
    ('DELETE', '/api/acces/locaux/compte-test', {}),
    ('GET', '/api/v1/appbackup', None),
    ('POST', '/api/v1/appbackup/create', {'passphrase': 'phrase-de-l-attaquant'}),
    ('GET', '/api/v1/appbackup/files/essai.kbak', None),
    ('POST', '/api/v1/appbackup/restore/apply', {'id': 'x'}),
    ('POST', '/api/v1/config/export', {'passphrase': 'phrase-de-l-attaquant'}),
    ('POST', '/api/v1/config/preview', {'yaml': ''}),
    ('POST', '/api/v1/config/apply', {'id': 'x'}),
    ('POST', '/api/v1/config/revisions/1/revert', {}),
    ('PUT', '/api/v1/updates/source', {'type': 'aucune'}),
    ('POST', '/api/v1/updates/apply', {}),
    ('PUT', '/api/v1/security/settings', {'actif': True}),
    ('PUT', '/api/v1/security/cutoff', {'actif': False}),
    ('PUT', '/api/v1/alerts', {'actif': False}),
    ('PUT', '/api/v1/alerts/secret', {'valeur': 'x'}),
    ('POST', '/api/v1/me/password', {'current': 'x', 'password': MDP, 'confirmation': MDP}),
])
def test_jeton_admin_refuse_sur_les_gestes_humains(tmp_path, methode, chemin, corps):
    from fastapi.testclient import TestClient
    app, socle = _socle(tmp_path / 'd', reauth_passerelle=True)
    try:
        with TestClient(app) as c:
            c.post('/api/v1/access/local', json={'username': 'compte-test', 'password': MDP, 'confirmation': MDP,
                                                 'role': 'reader'}, headers=H)
            j = _jeton(c)
            r = c.request(methode, chemin, headers=j, **({'json': corps} if corps is not None else {}))
            assert r.status_code == 403, (chemin, r.text)
            assert r.json()['key'] == 'auth.humain_requis'
            noms = [x['utilisateur'] for x in socle.acces.lister_locaux()]
            assert 'pirate' not in noms and 'compte-test' in noms
    finally:
        socle.stock.fermer()


def test_jeton_garde_ses_usages(tmp_path):
    """Lecture d'état et gestes de service restent permis au jeton (supervision, intégrations)."""
    from fastapi.testclient import TestClient
    app, socle = _socle(tmp_path / 'd', reauth_passerelle=True)
    try:
        with TestClient(app) as c:
            j = _jeton(c)
            for chemin in ('/api/v1/system', '/api/v1/me', '/api/v1/about',
                           '/api/v1/audit', '/api/v1/alerts', '/api/v1/config/schema', '/api/v1/config/export'):
                r = c.get(chemin, headers=j)
                assert r.status_code == 200, (chemin, r.text)
            assert c.post('/api/v1/updates/check', json={}, headers=j).status_code != 403
            assert c.post('/api/v1/alerts/problems/inconnu/ack', json={}, headers=j).status_code == 200
    finally:
        socle.stock.fermer()


def test_regles_humaines_de_l_appli(tmp_path):
    from fastapi.testclient import TestClient
    app, socle = _socle(tmp_path / 'd', reauth_passerelle=True)
    socle.humains.append((('POST',), '/api/v1/plans/', False))

    @app.post('/api/v1/plans/{n}/approve')
    def approuver(n: int):
        return {'ok': n}
    try:
        assert socle.humain_requis('POST', '/api/v1/plans/5/approve')
        assert not socle.humain_requis('GET', '/api/v1/plans/5')
        assert socle.humain_requis('PUT', '/api/v1/alerts') and socle.humain_requis('PUT', '/api/v1/alerts/')
        assert not socle.humain_requis('POST', '/api/v1/alerts/problems/x/ack')
        with TestClient(app) as c:
            j = _jeton(c)
            assert c.post('/api/v1/plans/5/approve', headers=j).json()['key'] == 'auth.humain_requis'
            assert c.post('/api/v1/plans/5/approve', headers=H).json() == {'ok': 5}
    finally:
        socle.stock.fermer()


# ---------------------------------------------------------------------- 1. ré-authentification de chaque méthode
def _acces(tmp_path, **k):
    _, socle = _socle(tmp_path / 'd', **k)
    socle.acces.creer_local('alice', MDP, 'admin', False, MDP)
    return socle


def test_reauth_local(tmp_path):
    socle = _acces(tmp_path)
    acc = socle.acces
    try:
        i = Identite('alice', 'admin', 'local')
        acc.reauth(i, MDP, {}, '10.0.0.1')
        for v in (None, '', 'faux-mot-de-passe', 'x' * 2000):
            with pytest.raises(Refus) as e:
                acc.reauth(i, v, {}, '10.0.0.1')
            assert e.value.code == 401 and e.value.cle == 'auth.reauth'
        refus = [x for x in socle.audit.lister(limite=50)['entrees'] if x['action'] == 'auth.refus']
        assert any((x.get('detail') or {}).get('motif') == 'reauth' for x in refus)
    finally:
        socle.stock.fermer()


def test_reauth_freinee(tmp_path):
    socle = _acces(tmp_path)
    try:
        i = Identite('alice', 'admin', 'local')
        with pytest.raises(Refus) as e:
            for _ in range(50):
                try:
                    socle.acces.reauth(i, 'faux-mot-de-passe', {}, '10.0.0.9')
                except Refus as x:
                    if x.code != 401:
                        raise
        assert e.value.code == 429
    finally:
        socle.stock.fermer()


def test_reauth_ad_par_liaison(tmp_path, monkeypatch):
    socle = _acces(tmp_path)
    acc = socle.acces
    vus = []

    def lier(cfg, utilisateur, mdp):
        vus.append((utilisateur, mdp))
        if mdp != 'bon-mdp-ad':
            raise Refus(401, 'auth.refus')
        return utilisateur.split('\\')[-1].lower(), ['dl-essai-admins']
    monkeypatch.setattr(acc, 'ad_authentifier', lier)
    try:
        i = Identite('bob', 'admin', 'ad', ['dl-essai-admins'])
        acc.reauth(i, 'bon-mdp-ad', {}, '10.0.0.2')
        with pytest.raises(Refus) as e:
            acc.reauth(i, 'mauvais', {}, '10.0.0.2')
        assert e.value.cle == 'auth.reauth'
        with pytest.raises(Refus) as e:
            acc.reauth(i, None, {}, '10.0.0.2')            # rien demandé à l'annuaire sans valeur
        assert e.value.cle == 'auth.reauth' and vus == [('bob', 'bon-mdp-ad'), ('bob', 'mauvais')]
        monkeypatch.setattr(acc, 'ad_authentifier', lambda cfg, u, m: ('carole', []))   # autre compte : refusé
        with pytest.raises(Refus):
            acc.reauth(i, 'bon-mdp-ad', {}, '10.0.0.2')
        monkeypatch.setattr(acc, 'ad_authentifier', lambda cfg, u, m: (_ for _ in ()).throw(
            Refus(503, 'acces.ad_injoignable', e='coupé')))
        with pytest.raises(Refus) as e:
            acc.reauth(i, 'bon-mdp-ad', {}, '10.0.0.2')
        assert e.value.code == 503                             # annuaire injoignable : dit tel quel
    finally:
        socle.stock.fermer()


def test_reauth_oidc_exige_la_preuve(tmp_path, monkeypatch):
    socle = _acces(tmp_path)
    acc = socle.acces
    try:
        i = Identite('alice', 'admin', 'oidc')
        with pytest.raises(Refus) as e:
            acc.reauth(i, MDP, {}, '10.0.0.3')                 # un mot de passe ne vaut rien pour OIDC
        assert e.value.code == 401 and e.value.cle == 'auth.reauth_oidc'
        pris = []
        monkeypatch.setattr(acc, 'oidc_reauth_consommer', lambda ident, cookies: pris.append(ident) or True)
        acc.reauth(i, None, {'essai_session': 'x'}, '10.0.0.3')
        assert pris == [i]
    finally:
        socle.stock.fermer()


def test_reauth_jeton_passerelle_dev(tmp_path):
    socle = _acces(tmp_path)
    try:
        with pytest.raises(Refus) as e:
            socle.acces.reauth(Identite('jeton:x', 'admin', 'jeton', jeton='1'), MDP, {}, '')
        assert e.value.code == 403 and e.value.cle == 'auth.humain_requis'
        with pytest.raises(Refus) as e:
            socle.acces.reauth(Identite('alice', 'admin', 'passerelle'), MDP, {}, '')
        assert e.value.code == 403 and e.value.cle == 'auth.reauth_passerelle'
        assert 'ESSAI_REAUTH_PASSERELLE=1' in e.value.message
        socle.acces.reauth(Identite('dev', 'admin', 'dev'), None, {}, '')        # développement local
        with pytest.raises(Refus):
            socle.acces.reauth(Identite('x', 'admin', 'inconnue'), MDP, {}, '')
    finally:
        socle.stock.fermer()
    socle = _acces(tmp_path / 'b', reauth_passerelle=True)
    try:
        socle.acces.reauth(Identite('alice', 'admin', 'passerelle'), None, {}, '')
    finally:
        socle.stock.fermer()


def test_reauth_passerelle_par_l_env(monkeypatch, tmp_path):
    monkeypatch.setenv('ESSAI_DONNEES', str(tmp_path))
    assert Appli.depuis_env('essai', '1.0.0').reauth_passerelle is False
    monkeypatch.setenv('ESSAI_REAUTH_PASSERELLE', '1')
    assert Appli.depuis_env('essai', '1.0.0').reauth_passerelle is True


def test_routes_passerelle_refusee_sans_reglage(tmp_path):
    from fastapi.testclient import TestClient
    app, socle = _socle(tmp_path / 'd')
    try:
        with TestClient(app) as c:
            r = c.post('/api/v1/access/local', json={'username': 'refuse', 'password': MDP, 'confirmation': MDP, 'role': 'reader'},
                       headers=H)
            assert r.status_code == 403 and r.json()['key'] == 'auth.reauth_passerelle'       # confirmer_acces : vrai par défaut
            socle.acces.creer_local('compte-test', MDP, 'reader', False)
            for m, chemin, corps in (('DELETE', '/api/v1/access/local/compte-test', {}),
                                     ('POST', '/api/v1/config/apply', {'id': 'x'}),
                                     ('POST', '/api/v1/access/sessions/close', {})):
                r = c.request(m, chemin, json=corps, headers=H)
                assert r.status_code == 403 and r.json()['key'] == 'auth.reauth_passerelle', (chemin, r.text)
            assert 'compte-test' in str(socle.acces.lister_locaux())
    finally:
        socle.stock.fermer()


def test_routes_local_confirmation(tmp_path):
    from fastapi.testclient import TestClient
    app, socle = _socle(tmp_path / 'd', reauth_passerelle=True)
    try:
        with TestClient(app) as c:
            c.post('/api/v1/access/local', json={'username': 'chef', 'password': MDP, 'confirmation': MDP,
                                                 'role': 'admin'}, headers=H)
            c.post('/api/v1/access/local', json={'username': 'compte-test', 'password': MDP, 'confirmation': MDP,
                                                 'role': 'reader'}, headers=H)
        with TestClient(app) as c:
            r = c.post('/api/v1/auth/login', json={'username': 'chef', 'password': MDP}, headers=X)
            assert r.status_code == 200, r.text
            r = c.request('DELETE', '/api/v1/access/local/compte-test', json={}, headers=X)
            assert r.status_code == 401 and r.json()['key'] == 'auth.reauth'
            r = c.request('DELETE', '/api/v1/access/local/compte-test', json={'confirmation': MDP}, headers=X)
            assert r.status_code == 200, r.text
            assert 'compte-test' not in str(socle.acces.lister_locaux())
    finally:
        socle.stock.fermer()


# ---------------------------------------------------------------------- 3. session.key hors des .kbak
def test_cle_des_sessions_hors_des_sauvegardes_et_neuve_a_la_restauration(tmp_path):
    from fastapi.testclient import TestClient
    from ksocle import kbak
    d, cible = tmp_path / 'd', tmp_path / 'nas'
    cible.mkdir()
    app, socle = _socle(d, reauth_passerelle=True)
    cle_avant = (d / 'secrets' / 'session.key').read_bytes()
    assert 'secrets/session.key' not in sv.lister(d)
    with TestClient(app) as c:
        r = c.put('/api/v1/appbackup', json={'phrase': PHRASE, 'phrase_confirmation': PHRASE, 'hote': 'essai-01a',
                                             'destination': {'type': 'local', 'chemin': str(cible)}}, headers=H)
        assert r.status_code == 200, r.text
        r = c.post('/api/v1/appbackup/run', json={}, headers=H).json()
        assert r['ok'] is True, r
        f = cible / r['nom']
        _, m = kbak.ouvrir(str(f), PHRASE, str(tmp_path / 'lu'))
        chemins = [x['chemin'] for x in m['elements']]
        assert not any(x.endswith('session.key') for x in chemins), chemins
        meta = json.loads(next((tmp_path / 'lu').rglob('meta.json')).read_text())
        assert 'secrets/session.key' in meta['exclus']
        up = c.post('/api/v1/appbackup/restore/upload', content=f.read_bytes(),
                    headers={**H, 'Content-Type': 'application/octet-stream', 'X-Nom-Fichier': r['nom']}).json()
        assert c.post('/api/v1/appbackup/restore/preview', json={'id': up['id'], 'passphrase': PHRASE},
                      headers=H).status_code == 200
        assert c.post('/api/v1/appbackup/restore/apply', json={'id': up['id']}, headers=H).json()['redemarrage']
        cookie = socle.acces.cookie_session(Identite('alice', 'admin', 'local'))
    socle.stock.fermer()
    app, socle = _socle(d, reauth_passerelle=True)
    try:
        cle_apres = (d / 'secrets' / 'session.key').read_bytes()
        assert cle_apres and cle_apres != cle_avant                      # régénérée à la restauration
        assert socle.acces._lire_jeton(cookie) is None                   # sessions d'avant : plus valables
        assert socle.sauvegarde.etat()['derniere_restauration']['fichier'] == r['nom']
    finally:
        socle.stock.fermer()


def test_ancienne_sauvegarde_avec_la_cle_restauree_sans_elle(tmp_path):
    """Un .kbak d'avant 0.5.2 contient secrets/session.key : la restauration l'ignore (ni refusée, ni posée)."""
    d = tmp_path / 'd'
    (d / 'secrets').mkdir(parents=True)
    (d / 'secrets' / 'session.key').write_text('cle-de-l-installation')
    (d / 'secrets' / 'autre').write_text('ancien')
    rid = 'abcdefgh1234'
    src = d / sv.DOSSIER / 'restauration' / rid / 'data' / 'files'
    (src / 'secrets').mkdir(parents=True)
    (src / 'secrets' / 'session.key').write_text('cle-de-la-sauvegarde')
    (src / 'secrets' / 'autre').write_text('restauré')
    (src / 'notes.txt').write_text('ok')
    files = [{'path': f'data/files/{p}', 'size': 1, 'sha256': '0'} for p in
             ('secrets/session.key', 'secrets/autre', 'notes.txt')]
    (d / sv.DOSSIER / 'restauration' / rid / 'manifest.json').write_text(json.dumps({'files': files}))
    (d / sv.DOSSIER / 'restauration' / 'EN-ATTENTE').write_text(json.dumps({'id': rid, 'fichier': 'x.kbak'}))
    fait = restauration_au_demarrage(d)
    assert fait and fait['fichiers'] == 2
    assert (d / 'secrets' / 'autre').read_text() == 'restauré' and (d / 'notes.txt').read_text() == 'ok'
    assert not (d / 'secrets' / 'session.key').exists()             # ni celle de la sauvegarde, ni l'ancienne
    socle = Socle(Appli(nom='essai', version='1.2.0', donnees=d, base=d / 'essai.sqlite'))
    try:
        neuve = (d / 'secrets' / 'session.key').read_text()
        assert neuve not in ('cle-de-la-sauvegarde', 'cle-de-l-installation') and len(neuve) > 40
    finally:
        socle.stock.fermer()
