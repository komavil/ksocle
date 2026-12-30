# SPDX-License-Identifier: AGPL-3.0-or-later
"""Ré-authentification OIDC d'une session ouverte (revue konfora 0.1.0, KF-APP-04) : POST /api/v1/auth/reauth/oidc
donne une URL prompt=login + max_age=0 ; le retour n'ouvre aucune session et dépose une preuve à usage unique pour
CETTE session (même compte, auth_time postérieur à la demande) ; `oidc_reauth_consommer` la prend une fois."""
import time
import urllib.parse

import pytest

pytest.importorskip('fastapi')
pytest.importorskip('jwt')

from test_oidc import BASE, FR, X, Fournisseur, _connexion, _regler, _socle  # noqa: E402


def _ouvert(tmp_path, claims=None):
    from fastapi.testclient import TestClient
    f = Fournisseur('https://id.exemple.lan', {'preferred_username': 'alice', 'groups': ['dl-essai-admins'],
                                               **(claims or {})})
    app, socle = _socle(tmp_path, f)
    c = TestClient(app, base_url=BASE, headers=FR)
    c.__enter__()
    _regler(c, emetteur=f.emetteur)
    assert _connexion(c, f).status_code == 302
    assert c.get('/api/v1/me').json()['methode'] == 'oidc'
    return c, f, socle


def _ident(socle, c):
    i, _ = socle.acces.identifier({}, c.cookies)
    return i


def _reauth(c, f, **surcharge):
    url = c.post('/api/v1/auth/reauth/oidc', json={}, headers=X).json()['url']
    q = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(url).query))
    assert q['prompt'] == 'login' and q['max_age'] == '0'
    assert c.get('/api/v1/auth/reauth/oidc').json()['attente'] is True
    f.surcharge = surcharge
    code, etat = f.autoriser(url)
    r = c.get('/auth/callback', params={'code': code, 'state': etat}, follow_redirects=False)
    assert r.status_code == 200 and 'text/html' in r.headers['content-type'] and 'set-cookie' not in r.headers
    return c.get('/api/v1/auth/reauth/oidc').json()


def test_reauth_oidc_preuve_a_usage_unique(tmp_path):
    c, f, socle = _ouvert(tmp_path)
    try:
        i = _ident(socle, c)
        assert not socle.acces.oidc_reauth_consommer(i, c.cookies)          # rien avant la confirmation
        etat = _reauth(c, f, auth_time=int(time.time()))
        assert etat['confirme'] is True
        assert socle.acces.oidc_reauth_consommer(i, c.cookies)               # un geste
        assert not socle.acces.oidc_reauth_consommer(i, c.cookies)           # pas deux
        actions = [(e['action'], e['resultat']) for e in socle.audit.lister(limite=20)['entrees']]
        assert ('auth.reauth', 'ok') in actions
    finally:
        c.__exit__(None, None, None)
        socle.stock.fermer()


@pytest.mark.parametrize('surcharge, cle', [
    ({}, 'auth.reauth_oidc_ancienne'),                                         # auth_time absent
    ({'auth_time': int(time.time()) - 3600}, 'auth.reauth_oidc_ancienne'),      # session ancienne chez le fournisseur
    ({'auth_time': 'maintenant'}, 'auth.reauth_oidc_ancienne'),
    ({'auth_time': int(time.time()), 'preferred_username': 'bob'}, 'auth.reauth_oidc_autre'),
])
def test_reauth_oidc_refusee(tmp_path, surcharge, cle):
    c, f, socle = _ouvert(tmp_path)
    try:
        etat = _reauth(c, f, **surcharge)
        assert etat['confirme'] is False and etat['echec'] == cle and etat['detail']
        assert not socle.acces.oidc_reauth_consommer(_ident(socle, c), c.cookies)
        assert c.get('/api/v1/me').json()['utilisateur'] == 'alice'           # session inchangée
    finally:
        c.__exit__(None, None, None)
        socle.stock.fermer()


def test_reauth_oidc_liee_a_la_session_et_annulation(tmp_path):
    from fastapi.testclient import TestClient
    c, f, socle = _ouvert(tmp_path)
    try:
        # même compte, autre session (autre navigateur) : la preuve de la première ne lui sert pas
        f.surcharge = {}
        c2 = TestClient(c.app, base_url=BASE, headers=FR)
        with c2:
            time.sleep(1.1)                                   # autre date d'ouverture : autre session
            assert _connexion(c2, f).status_code == 302
            assert _reauth(c, f, auth_time=int(time.time()))['confirme'] is True
            assert not socle.acces.oidc_reauth_consommer(_ident(socle, c2), c2.cookies)
            assert socle.acces.oidc_reauth_consommer(_ident(socle, c), c.cookies)
        # annulation chez le fournisseur : motif rendu, aucune preuve
        url = c.post('/api/v1/auth/reauth/oidc', json={}, headers=X).json()['url']
        _, etat = f.autoriser(url)
        r = c.get('/auth/callback', params={'error': 'access_denied', 'state': etat}, follow_redirects=False)
        assert r.status_code == 200 and 'set-cookie' not in r.headers
        e = c.get('/api/v1/auth/reauth/oidc').json()
        assert e['confirme'] is False and e['echec'] == 'auth.oidc_erreur' and 'access_denied' in e['detail']
    finally:
        c.__exit__(None, None, None)
        socle.stock.fermer()


def test_reauth_oidc_refusee_hors_session_oidc(tmp_path):
    from fastapi.testclient import TestClient
    c, f, socle = _ouvert(tmp_path)
    try:
        anonyme = TestClient(c.app, base_url=BASE, headers=FR)
        assert anonyme.post('/api/v1/auth/reauth/oidc', json={}, headers=X).status_code == 401
        # passerelle / jeton : pas une session OIDC
        r = c.post('/api/v1/auth/reauth/oidc', json={}, headers={'X-Essai-Cle': 'cle-test', **X})
        assert r.status_code == 400 and r.json()['key'] == 'auth.reauth_oidc_inutile'
        from ksocle.admin.acces import Identite
        assert not socle.acces.oidc_reauth_consommer(Identite('alice', 'admin', 'local'), c.cookies)
    finally:
        c.__exit__(None, None, None)
        socle.stock.fermer()
