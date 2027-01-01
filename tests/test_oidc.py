# SPDX-License-Identifier: AGPL-3.0-or-later
"""Connexion OIDC standard (ksocle.admin.oidc + acces) avec un fournisseur OIDC simulé en mémoire
(httpx.MockTransport : découverte, JWKS, jeton, UserInfo ; aucun réseau) : chaque fournisseur préréglé (Keycloak,
Entra ID, authentik, Authelia, Pocket ID, Zitadel, Okta, Google, Dex, autre), client confidentiel (Basic / post) et
public (PKCE seul), migration du réglage Keycloak d'avant, « Tester la connexion », et les refus (state, nonce, PKCE,
émetteur, audience, horloge, algorithme, signature, clé inconnue, mix-up, groupes absents, Entra « overage »)."""
import base64
import hashlib
import json
import logging
import secrets
import time
import re
import urllib.parse

import pytest

pytest.importorskip('fastapi')
httpx = pytest.importorskip('httpx')
jwt = pytest.importorskip('jwt')

from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa  # noqa: E402

from ksocle.admin import oidc as O  # noqa: E402

H = {'X-Essai-Cle': 'cle-test', 'X-Requested-With': 'essai'}
X = {'X-Requested-With': 'essai'}
FR = {'X-Langue': 'fr'}
SECRET = secrets.token_urlsafe(24)           # tiré à chaque exécution (aucun secret écrit dans le dépôt)
BASE = 'https://essai.exemple.lan'


class Fournisseur:
    """Fournisseur OIDC simulé : il vérifie ce qu'un vrai vérifierait (redirect URI, PKCE S256, authentification du
    client, code à usage unique) et signe l'id_token avec les claims voulus."""

    def __init__(self, emetteur, claims=None, info=None, alg='RS256', auth=('client_secret_basic', 'client_secret_post'),
                 fin_session=True, client_id='essai', secret=SECRET, public=False):
        self.emetteur, self.claims, self.info, self.alg = emetteur, dict(claims or {}), info, alg
        self.client_id, self.secret, self.public = client_id, secret, public
        self.auth, self.fin_session = auth, fin_session
        self.cle = self._cle(alg)
        self.kid = 'k1'
        self.codes, self.recus, self.jwks_lus = {}, [], 0
        self.surcharge = {}            # claims imposés à l'id_token (cas d'erreur)
        self.entete = {}
        self.cle_signature = None      # autre clé que celle publiée (signature invalide)
        self.issuer_annonce = emetteur

    @staticmethod
    def _cle(alg):
        if alg.startswith('ES'):
            return ec.generate_private_key(ec.SECP256R1())
        if alg == 'EdDSA':
            return ed25519.Ed25519PrivateKey.generate()
        return rsa.generate_private_key(public_exponent=65537, key_size=2048)

    def jwk(self):
        algo = {'RS': jwt.algorithms.RSAAlgorithm, 'PS': jwt.algorithms.RSAAlgorithm,
                'ES': jwt.algorithms.ECAlgorithm}.get(self.alg[:2], jwt.algorithms.OKPAlgorithm)
        d = json.loads(algo.to_jwk(self.cle.public_key()))
        d.update(kid=self.kid, use='sig')
        return d

    def meta(self):
        m = {'issuer': self.issuer_annonce, 'authorization_endpoint': self.emetteur.rstrip('/') + '/auth',
             'token_endpoint': self.emetteur.rstrip('/') + '/token', 'jwks_uri': self.emetteur.rstrip('/') + '/jwks',
             'userinfo_endpoint': self.emetteur.rstrip('/') + '/userinfo',
             'id_token_signing_alg_values_supported': [self.alg], 'code_challenge_methods_supported': ['S256'],
             'token_endpoint_auth_methods_supported': list(self.auth) + (['none'] if self.public else [])}
        if self.fin_session:
            m['end_session_endpoint'] = self.emetteur.rstrip('/') + '/logout'
        return m

    def autoriser(self, url):
        """Le navigateur suit l'URL d'autorisation, l'utilisateur se connecte : -> (code, state)."""
        q = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(url).query))
        assert url.startswith(self.meta()['authorization_endpoint'] + '?')
        assert q['response_type'] == 'code' and q['code_challenge_method'] == 'S256' and 'openid' in q['scope'].split()
        assert q['client_id'] == self.client_id and q['state'] and q['nonce']
        code = 'code-' + q['state'][:8]
        self.codes[code] = q
        return code, q['state']

    def jeton(self, q):
        now = int(time.time())
        c = {'iss': self.emetteur, 'aud': self.client_id, 'sub': 'u-123', 'iat': now, 'exp': now + 300,
             'nonce': q['nonce'], **self.claims, **self.surcharge}
        c = {k: v for k, v in c.items() if v is not None}
        cle = self.cle_signature or self.cle
        if self.alg.startswith('HS'):
            cle = self.secret
        return jwt.encode(c, cle, algorithm=self.alg, headers={'kid': self.kid, **self.entete})

    def __call__(self, req: httpx.Request):
        url = str(req.url).split('?')[0]
        racine = self.emetteur.rstrip('/')
        if url == racine + '/.well-known/openid-configuration':
            return httpx.Response(200, json=self.meta())
        if url == racine + '/jwks':
            self.jwks_lus += 1
            return httpx.Response(200, json={'keys': [self.jwk()]})
        if url == racine + '/userinfo':
            if req.headers.get('authorization') != 'Bearer acces-opaque':
                return httpx.Response(401)
            return httpx.Response(200, json=self.info if self.info is not None else {'sub': 'u-123'})
        if url == racine + '/token':
            f = dict(urllib.parse.parse_qsl(req.content.decode()))
            self.recus.append({'form': f, 'authorization': req.headers.get('authorization')})
            q = self.codes.pop(f.get('code'), None)
            if not q or f.get('redirect_uri') != q['redirect_uri'] or f.get('grant_type') != 'authorization_code':
                return httpx.Response(400, json={'error': 'invalid_grant'})
            defi = base64.urlsafe_b64encode(hashlib.sha256(f.get('code_verifier', '').encode()).digest()).decode().rstrip('=')
            if defi != q['code_challenge']:
                return httpx.Response(400, json={'error': 'invalid_grant', 'error_description': 'PKCE'})
            if not self._client_ok(f, req.headers.get('authorization')):
                return httpx.Response(401, json={'error': 'invalid_client'})
            return httpx.Response(200, json={'id_token': self.jeton(q), 'access_token': 'acces-opaque',
                                             'token_type': 'Bearer'})
        return httpx.Response(404)

    def _client_ok(self, f, basic):
        if self.public:
            return f.get('client_id') == self.client_id and 'client_secret' not in f and not basic
        if basic:
            u, _, p = base64.b64decode(basic.split(' ', 1)[1]).decode().partition(':')
            return 'client_secret_basic' in self.auth and urllib.parse.unquote(u) == self.client_id \
                and urllib.parse.unquote(p) == self.secret
        return 'client_secret_post' in self.auth and f.get('client_secret') == self.secret


def _socle(tmp_path, fournisseur=None):
    from fastapi import FastAPI
    from ksocle.admin import Appli, Socle
    d = tmp_path / 'd'
    d.mkdir(parents=True, exist_ok=True)
    socle = Socle(Appli(nom='essai', version='1.0.0', donnees=d, base=d / 'essai.sqlite', cle_passerelle='cle-test', reauth_passerelle=True))
    if fournisseur:
        socle.acces.transport_oidc = httpx.MockTransport(fournisseur)
    app = FastAPI()
    socle.installer(app)
    return app, socle


def _regler(c, **k):
    corps = {'actif': True, 'client_id': 'essai', 'secret': SECRET, 'url_publique': BASE,
             'groupes_admin': ['dl-essai-admins'], **k}
    r = c.put('/api/v1/access/oidc', json=corps, headers=H)
    assert r.status_code == 200, r.text
    return r.json()


def _connexion(c, f, suivant='/'):
    """Bouton « Se connecter avec … » -> fournisseur -> retour : -> réponse du retour."""
    r = c.get('/auth/oidc', params={'suivant': suivant}, follow_redirects=False)
    assert r.status_code == 302, r.text
    code, etat = f.autoriser(r.headers['location'])
    return c.get('/auth/callback', params={'code': code, 'state': etat}, follow_redirects=False)


def _erreur(c, r):
    """L'adresse ne porte qu'une référence ; le motif vient du serveur, une seule fois."""
    assert r.status_code == 302 and re.fullmatch(r'/\?erreur=[\w-]{16}', r.headers['location'])
    lire = lambda: c.get('/api/v1/auth/methods' + r.headers['location'][1:]).json().get('erreur_retour')      # noqa: E731
    motif = lire()
    assert motif and lire() is None
    return motif


# ---------------------------------------------------------------------- claims (Python pur)
def test_lire_chemin_imbrique_tableau_chaine_objet():
    c = {'realm_access': {'roles': ['admin', 'x']}, 'resource_access': {'mon.client': {'roles': ['op']}},
         'groups': '/dl-a', 'urn:zitadel:iam:org:project:roles': {'lecture': {'123': 'org.lan'}}, 'n': 7}
    assert O.lire_chemin(c, 'realm_access.roles') == ['admin', 'x']
    assert O.lire_chemin(c, 'resource_access.mon.client.roles') == ['op']           # client avec un point
    assert O.lire_chemin(c, 'urn:zitadel:iam:org:project:roles') == {'lecture': {'123': 'org.lan'}}
    assert O.lire_chemin(c, 'absent.x') is None and O.lire_chemin(c, 'groups.x') is None
    assert O.valeurs(c['groups']) == ['/dl-a'] and O.valeurs({'a': 1, 'b': 2}) == ['a', 'b']
    assert O.valeurs([1, 'a', True, None, {'x': 1}]) == ['1', 'a'] and O.valeurs(None) == [] and O.valeurs(7) == ['7']
    cfg = {'claim_groupes': 'groups, resource_access.{client_id}.roles, realm_access.roles', 'client_id': 'mon.client'}
    assert O.groupes_des_claims(c, cfg) == (['/dl-a', 'op', 'admin', 'x'],
                                            ['groups', 'resource_access.mon.client.roles', 'realm_access.roles'])


def test_nom_utilisateur_et_email_non_verifie():
    assert O.nom_utilisateur({'upn': 'a@b.fr', 'sub': 's'}, {'claim_utilisateur': 'upn'}) == 'a@b.fr'
    assert O.nom_utilisateur({'email': 'e@x.fr', 'sub': 's'}, {'claim_utilisateur': 'preferred_username'}) == 'e@x.fr'
    assert O.nom_utilisateur({'sub': 's\x00\n'}, {'claim_utilisateur': 'x'}) == 's'
    cfg = {'claim_groupes': 'email, hd'}
    assert O.groupes_des_claims({'email': 'a@x.fr', 'hd': 'x.fr', 'email_verified': False}, cfg) == (['x.fr'], ['hd'])
    assert O.groupes_des_claims({'email': 'a@x.fr', 'email_verified': True}, cfg) == (['a@x.fr'], ['email'])


def test_claims_masques_et_chemins_valides():
    m = O.claims_masques({'nonce': 'n', 'sid': 's', 'at_hash': 'h', 'email': 'a@x.fr', 'long': 'x' * 500})
    assert m['nonce'] == m['sid'] == m['at_hash'] == '•••' and m['email'] == 'a@x.fr' and len(m['long']) == 201
    assert O.chemins_valides('groups, roles') and O.chemins_valides('resource_access.{client_id}.roles')
    assert not O.chemins_valides('a b') and not O.chemins_valides('a,b,c,d,e,f') and not O.chemins_valides('', requis=True)
    assert set(O.FOURNISSEURS) == {'keycloak', 'entra', 'authentik', 'authelia', 'pocketid', 'zitadel', 'okta',
                                   'google', 'dex', 'autre'}
    for f in O.FOURNISSEURS.values():
        assert 'openid' in f['portees'].split() and O.chemins_valides(f['claim_groupes'])


# ---------------------------------------------------------------------- un fournisseur préréglé de bout en bout
CAS = {
    # fournisseur : (émetteur réel d'exemple, claims de l'id_token, UserInfo, groupe admin réglé, claim du nom, attendu)
    'keycloak': ('https://kc.exemple.lan/realms/essai', {'preferred_username': 'alice', 'groups': ['/dl-essai-admins']},
                 None, 'dl-essai-admins', None, 'alice'),
    'entra': ('https://login.microsoftonline.com/0b5c8a2e-1111-2222-3333-444455556666/v2.0',
              {'preferred_username': 'alice@exemple.fr', 'groups': ['3f2504e0-4f89-11d3-9a0c-0305e82c3301'],
               'roles': ['Essai.Lecture']}, None, '3F2504E0-4F89-11D3-9A0C-0305E82C3301', None, 'alice@exemple.fr'),
    'authentik': ('https://ak.exemple.lan/application/o/essai/',
                  {'preferred_username': 'alice', 'groups': ['dl-essai-admins']}, None, 'dl-essai-admins', None, 'alice'),
    # Authelia : groupes dans UserInfo par défaut (pas dans l'id_token)
    'authelia': ('https://auth.exemple.lan', {}, {'sub': 'u-123', 'preferred_username': 'alice',
                                                  'groups': ['dl-essai-admins']}, 'dl-essai-admins', None, 'alice'),
    'pocketid': ('https://id.exemple.lan', {'preferred_username': 'alice', 'groups': ['dl-essai-admins']}, None,
                 'dl-essai-admins', None, 'alice'),
    'zitadel': ('https://essai-abc.zitadel.cloud', {'preferred_username': 'alice@essai.zitadel.cloud',
                                                    'urn:zitadel:iam:org:project:roles': {'admin': {'1': 'essai'}}},
                None, 'admin', None, 'alice@essai.zitadel.cloud'),
    'okta': ('https://essai.okta.com/oauth2/default', {'preferred_username': 'alice@exemple.fr', 'groups': ['Essai-Admins']},
             None, 'essai-admins', None, 'alice@exemple.fr'),
    'google': ('https://accounts.google.com', {'email': 'alice@exemple.fr', 'email_verified': True, 'hd': 'exemple.fr'},
               None, 'exemple.fr', None, 'alice@exemple.fr'),
    'dex': ('https://dex.exemple.lan/dex', {'preferred_username': 'alice', 'groups': ['dl-essai-admins']}, None,
            'dl-essai-admins', None, 'alice'),
    'autre': ('https://sso.exemple.lan', {'upn': 'alice@exemple.fr', 'groups': 'dl-essai-admins'}, None,
              'dl-essai-admins', 'upn', 'alice@exemple.fr'),
}


@pytest.mark.parametrize('nom', list(CAS))
def test_fournisseur_preregle_bout_en_bout(tmp_path, nom):
    from fastapi.testclient import TestClient
    emetteur, claims, info, groupe, claim_nom, attendu = CAS[nom]
    p = O.FOURNISSEURS[nom]
    f = Fournisseur(emetteur, claims, info, auth=('client_secret_post',) if nom == 'entra' else ('client_secret_basic',))
    app, socle = _socle(tmp_path, f)
    with TestClient(app, base_url=BASE, headers=FR) as c:
        cfg = _regler(c, fournisseur=nom, emetteur=emetteur, portees=p['portees'], claim_groupes=p['claim_groupes'],
                      claim_utilisateur=claim_nom or p['claim_utilisateur'], groupes_admin=[groupe])
        assert cfg['oidc']['fournisseur'] == nom and 'secret' not in cfg['oidc'] and cfg['oidc']['secret_defini']
        assert SECRET not in json.dumps(cfg)
        m = c.get('/api/v1/auth/methods').json()
        assert m['oidc'] is True and m['oidc_nom'] == p['nom'] and m['oidc_fournisseur'] == nom
        r = _connexion(c, f, '/#/tableau')
        assert r.status_code == 302 and r.headers['location'] == '/#/tableau', r.headers.get('location')
        moi = c.get('/api/v1/me').json()
        assert (moi['utilisateur'], moi['role'], moi['methode']) == (attendu, 'admin', 'oidc')
    # authentification du client comme le fournisseur l'annonce (Entra : client_secret_post seulement)
    envoi = f.recus[-1]
    if nom == 'entra':
        assert envoi['form']['client_secret'] == SECRET and not envoi['authorization']
    else:
        assert envoi['authorization'].startswith('Basic ') and 'client_secret' not in envoi['form']
    socle.stock.fermer()


def test_client_public_pkce_seul(tmp_path):
    from fastapi.testclient import TestClient
    f = Fournisseur('https://id.exemple.lan', {'groups': ['dl-essai-admins']}, public=True)
    app, socle = _socle(tmp_path, f)
    with TestClient(app, base_url=BASE, headers=FR) as c:
        r = c.put('/api/v1/access/oidc', json={'actif': True, 'fournisseur': 'pocketid', 'type_client': 'public',
                                               'emetteur': f.emetteur, 'groupes_admin': ['dl-essai-admins'],
                                               'url_publique': BASE}, headers=H)
        assert r.status_code == 200, r.text                      # pas de secret exigé pour un client public
        assert c.post('/api/v1/access/oidc/test', json={}, headers=H).json()['auth_client'] == 'none'
        assert _connexion(c, f).status_code == 302 and c.get('/api/v1/me').json()['role'] == 'admin'
    assert 'client_secret' not in f.recus[-1]['form'] and not f.recus[-1]['authorization']
    socle.stock.fermer()


def test_algorithmes_es256_et_eddsa(tmp_path):
    from fastapi.testclient import TestClient
    for alg in ('ES256', 'EdDSA', 'PS256'):
        f = Fournisseur('https://id.exemple.lan', {'groups': ['dl-essai-admins']}, alg=alg)
        app, socle = _socle(tmp_path / alg, f)
        with TestClient(app, base_url=BASE, headers=FR) as c:
            _regler(c, emetteur=f.emetteur)
            assert _connexion(c, f).status_code == 302 and c.get('/api/v1/me').status_code == 200, alg
        socle.stock.fermer()


# ---------------------------------------------------------------------- compatibilité : réglage Keycloak d'avant
def test_migration_reglage_keycloak(tmp_path):
    from fastapi.testclient import TestClient
    f = Fournisseur('https://kc.exemple.lan/realms/ancien', {'preferred_username': 'bob', 'groups': ['/dl-essai-op']})
    app, socle = _socle(tmp_path, f)
    ancien = {'actif': True, 'emetteur': f.emetteur, 'client_id': 'essai', 'portees': 'openid profile email',
              'claim_groupes': 'groups', 'claim_utilisateur': 'preferred_username', 'groupes_admin': [],
              'groupes_operateur': ['dl-essai-op'], 'groupes_lecture': [], 'url_publique': BASE}
    socle.stock.poser('oidc', ancien)                   # tel qu'écrit par ksocle ≤ 0.4
    socle.acces.ecrire_secret('oidc-client-secret', SECRET)
    cfg = socle.acces.oidc_cfg()
    assert cfg['fournisseur'] == 'keycloak' and cfg['type_client'] == 'confidentiel' and cfg['auth_client'] == 'auto'
    assert all(cfg[k] == v for k, v in ancien.items())  # aucun champ perdu
    with TestClient(app, base_url=BASE, headers=FR) as c:
        assert c.get('/api/v1/auth/methods').json()['oidc_nom'] == 'Keycloak'
        assert _connexion(c, f).status_code == 302 and c.get('/api/v1/me').json()['role'] == 'operator'
        # enregistrer un seul champ garde le reste (et ne réclame pas un nouveau secret)
        assert c.put('/api/v1/access/oidc', json={'nom_affiche': 'SSO maison'}, headers=H).status_code == 200
    assert socle.stock.reglage('oidc')['groupes_operateur'] == ['dl-essai-op']
    assert socle.acces.methodes()['oidc_nom'] == 'SSO maison'
    # export de la configuration : les nouveaux champs sont dans la section access
    assert socle.config.sections['access'].lire()['oidc']['fournisseur'] == 'keycloak'
    socle.stock.fermer()


# ---------------------------------------------------------------------- validation du réglage (serveur)
@pytest.mark.parametrize('corps, cle', [
    ({'emetteur': 'https://{hôte}/realms/{realm}'}, 'acces.oidc_modele'),
    ({'emetteur': 'http://kc.exemple.lan/realms/x'}, 'acces.oidc_https'),
    ({'emetteur': 'ftp://x'}, 'champ.url'),
    ({'fournisseur': 'facebook'}, 'champ.choix'),
    ({'type_client': 'hybride'}, 'champ.choix'),
    ({'auth_client': 'private_key_jwt'}, 'champ.choix'),
    ({'portees': 'profile email'}, 'acces.oidc_portees'),
    ({'claim_groupes': 'groups; drop'}, 'acces.oidc_claim'),
    ({'claim_utilisateur': ''}, 'acces.oidc_claim'),
    ({'claim_utilisateur': 'email, sub'}, 'acces.oidc_claim'),
    ({'client_id': 'a b'}, 'acces.oidc_client'),
    ({'nom_affiche': 'x' * 61}, 'champ.texte'),
    ({'groupes_admin': [{'id': 'g', 'libelle': 'x' * 101}]}, 'acces.groupe_libelle'),
    ({'groupes_admin': ['\x00']}, 'acces.groupe_invalide'),
    ({'actif': True, 'emetteur': 'https://id.exemple.lan', 'groupes_admin': ['g'], 'url_publique': BASE},
     'acces.oidc_secret'),
    ({'actif': True, 'emetteur': 'https://id.exemple.lan'}, 'acces.un_groupe'),
    ({'actif': True, 'emetteur': 'https://id.exemple.lan', 'groupes_admin': ['g'], 'secret': 'x'},
     'acces.oidc_url_publique'),
    ({'secret': ' avec-espace'}, 'acces.oidc_secret_espaces'),
    ({'secret': 'a\nb'}, 'champ.texte'),
])
def test_reglage_refuse(tmp_path, corps, cle):
    from fastapi.testclient import TestClient
    app, socle = _socle(tmp_path)
    with TestClient(app) as c:
        r = c.put('/api/v1/access/oidc', json=corps, headers=H)
        assert r.status_code == 422 and r.json()['key'] == cle, r.text
    socle.stock.fermer()


def test_groupes_avec_libelle_et_http_local(tmp_path):
    from fastapi.testclient import TestClient
    app, socle = _socle(tmp_path)
    with TestClient(app) as c:
        g = '3f2504e0-4f89-11d3-9a0c-0305e82c3301'
        r = c.put('/api/v1/access/oidc', json={'emetteur': 'http://localhost:8080/realms/x', 'groupes_admin': [
            {'id': g, 'libelle': 'Admins essai'}, 'dl-b'], 'groupes_lecture': [{'id': 'r', 'libelle': ''}]}, headers=H)
        o = r.json()['oidc']
        assert o['groupes_admin'] == [g, 'dl-b'] and o['libelles'] == {g: 'Admins essai'}
        # libellé d'un groupe retiré : oublié
        o = c.put('/api/v1/access/oidc', json={'groupes_admin': ['dl-b']}, headers=H).json()['oidc']
        assert o['libelles'] == {}
        assert [x['id'] for x in r.json()['oidc_fournisseurs']][:2] == ['keycloak', 'entra']
    socle.stock.fermer()


# ---------------------------------------------------------------------- refus à la connexion
def _pret(tmp_path, **k):
    from fastapi.testclient import TestClient
    f = Fournisseur('https://id.exemple.lan', {'preferred_username': 'alice', 'groups': ['dl-essai-admins']}, **k)
    app, socle = _socle(tmp_path, f)
    c = TestClient(app, base_url=BASE, headers=FR)
    c.__enter__()
    _regler(c, emetteur=f.emetteur)
    return f, socle, c


@pytest.mark.parametrize('cas, attendu', [
    ({'nonce': 'autre'}, 'nonce'),
    ({'aud': 'autre-client'}, 'audience'),
    ({'iss': 'https://pirate.exemple.lan'}, 'issuer'),
    ({'exp': int(time.time()) - 3600}, 'expired'),
    ({'iat': int(time.time()) + 3600}, 'iat'),
    ({'exp': None}, 'exp'),
    ({'aud': ['essai', 'autre'], 'azp': 'autre'}, 'azp'),
])
def test_id_token_refuse(tmp_path, cas, attendu):
    f, socle, c = _pret(tmp_path)
    f.surcharge = cas
    msg = _erreur(c, _connexion(c, f))
    assert 'id_token' in msg and attendu in msg.lower(), msg
    assert c.get('/api/v1/me').status_code == 401
    c.__exit__(None, None, None)
    socle.stock.fermer()


def test_horloge_tolerance_60_s(tmp_path):
    f, socle, c = _pret(tmp_path)
    f.surcharge = {'iat': int(time.time()) + 30, 'exp': int(time.time()) - 30}     # dans la tolérance
    assert _connexion(c, f).headers['location'] == '/'
    c.__exit__(None, None, None)
    socle.stock.fermer()


def test_signature_algorithme_et_cle(tmp_path):
    f, socle, c = _pret(tmp_path)
    f.cle_signature = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    assert 'signature' in _erreur(c, _connexion(c, f)).lower()
    f.cle_signature = None
    # authentik sans clé de signature : HS256 avec le secret du client -> refus explicite
    f.alg = 'HS256'
    assert 'HS256' in _erreur(c, _connexion(c, f))
    f.alg = 'RS256'
    # alg « none » : jamais
    f.jeton = lambda q: jwt.encode({'iss': f.emetteur, 'aud': 'essai', 'sub': 'x', 'iat': int(time.time()),
                                    'exp': int(time.time()) + 60, 'nonce': q['nonce']}, None, algorithm='none')
    assert 'non admis' in _erreur(c, _connexion(c, f))
    c.__exit__(None, None, None)
    socle.stock.fermer()


def test_rotation_des_cles_jwks_relu(tmp_path):
    f, socle, c = _pret(tmp_path)
    assert _connexion(c, f).status_code == 302 and f.jwks_lus == 1
    f.cle, f.kid = Fournisseur._cle('RS256'), 'k2'                  # nouvelle clé chez le fournisseur
    socle.acces._meta[f.emetteur]['_jwks_ts'] -= 120                 # dernière lecture il y a 2 min
    assert _connexion(c, f).headers['location'] == '/' and f.jwks_lus == 2
    c.__exit__(None, None, None)
    socle.stock.fermer()


def test_state_usage_unique_et_inconnu(tmp_path):
    f, socle, c = _pret(tmp_path)
    r = c.get('/auth/oidc', follow_redirects=False)
    code, etat = f.autoriser(r.headers['location'])
    assert c.get('/auth/callback', params={'code': code, 'state': etat}, follow_redirects=False).headers['location'] == '/'
    f.codes[code] = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(r.headers['location']).query))
    assert 'invalide ou expiré' in _erreur(c, c.get('/auth/callback', params={'code': code, 'state': etat},
                                                 follow_redirects=False))
    assert 'invalide ou expiré' in _erreur(c, c.get('/auth/callback', params={'code': 'x', 'state': 'inconnu'},
                                                 follow_redirects=False))
    c.__exit__(None, None, None)
    socle.stock.fermer()


def test_pkce_et_redirect_uri_fixes(tmp_path):
    f, socle, c = _pret(tmp_path)
    r = c.get('/auth/oidc', follow_redirects=False)
    code, etat = f.autoriser(r.headers['location'])
    socle.acces._etats[etat]['verif'] = 'autre-verificateur'            # code volé rejoué sans le bon vérificateur
    assert 'HTTP 400' in _erreur(c, c.get('/auth/callback', params={'code': code, 'state': etat}, follow_redirects=False))
    # la redirect URI du retour est celle mémorisée avec le state, pas celle de l'en-tête Host du retour
    socle.stock.poser('oidc', {**socle.stock.reglage('oidc'), 'url_publique': ''})
    r = c.get('/auth/oidc', headers={'host': 'essai.exemple.lan'}, follow_redirects=False)
    code, etat = f.autoriser(r.headers['location'])
    assert f.codes[code]['redirect_uri'] == 'https://essai.exemple.lan/auth/callback'
    r = c.get('/auth/callback', params={'code': code, 'state': etat}, headers={'x-forwarded-host': 'pirate.lan'},
              follow_redirects=False)
    assert r.headers['location'] == '/' and f.recus[-1]['form']['redirect_uri'] == 'https://essai.exemple.lan/auth/callback'
    c.__exit__(None, None, None)
    socle.stock.fermer()


def test_mixup_iss_et_suivant(tmp_path):
    f, socle, c = _pret(tmp_path)
    r = c.get('/auth/oidc', follow_redirects=False)
    code, etat = f.autoriser(r.headers['location'])
    assert 'invalide' in _erreur(c, c.get('/auth/callback', params={'code': code, 'state': etat,
                                                                 'iss': 'https://autre.lan'}, follow_redirects=False))
    for mauvais in ('//pirate.lan', 'https://pirate.lan', '/\\pirate.lan'):
        assert _connexion(c, f, mauvais).headers['location'] == '/'
    c.__exit__(None, None, None)
    socle.stock.fermer()


def test_decouverte_emetteur_different(tmp_path):
    f, socle, c = _pret(tmp_path)
    f.issuer_annonce = 'https://autre.exemple.lan'
    socle.acces._meta.clear()
    r = c.post('/api/v1/access/oidc/test', json={}, headers=H)
    assert r.status_code == 503 and r.json()['key'] == 'acces.oidc_annonce'
    c.__exit__(None, None, None)
    socle.stock.fermer()


def test_groupe_absent_et_depassement_entra(tmp_path, caplog):
    f, socle, c = _pret(tmp_path)
    f.claims = {'preferred_username': 'carole', 'groups': ['autre']}
    assert 'Aucun groupe ou rôle OIDC' in _erreur(c, _connexion(c, f))
    f.claims = {'preferred_username': 'carole', '_claim_names': {'groups': 'src1'},
                '_claim_sources': {'src1': {'endpoint': 'https://graph.microsoft.com/v1.0/x'}}}
    assert 'overage' in _erreur(c, _connexion(c, f))
    refus = [e for e in socle.audit.lister(limite=50)['entrees'] if e['action'] == 'auth.refus']
    assert len(refus) == 2 and refus[0]['acteur'] == 'carole'
    c.__exit__(None, None, None)
    socle.stock.fermer()


def test_userinfo_sub_different_ignore(tmp_path):
    f, socle, c = _pret(tmp_path)
    f.claims = {'preferred_username': 'alice'}
    f.info = {'sub': 'quelqu-un-d-autre', 'groups': ['dl-essai-admins']}
    assert 'Aucun groupe' in _erreur(c, _connexion(c, f))
    f.info = {'sub': 'u-123', 'groups': ['dl-essai-admins'], 'preferred_username': 'remplace'}
    assert _connexion(c, f).headers['location'] == '/'
    assert c.get('/api/v1/me').json()['utilisateur'] == 'alice'      # l'id_token garde la priorité
    c.__exit__(None, None, None)
    socle.stock.fermer()


def test_inactif_et_deconnexion(tmp_path):
    f, socle, c = _pret(tmp_path)
    assert _connexion(c, f).status_code == 302
    r = c.post('/api/v1/auth/logout', json={}, headers=X).json()['redirection']
    assert r.startswith('https://id.exemple.lan/logout?') and 'post_logout_redirect_uri=https%3A%2F%2Fessai' in r
    f.fin_session = False                                           # Authelia, Google : déconnexion locale seule
    socle.acces._meta.clear()
    assert _connexion(c, f).status_code == 302
    assert c.post('/api/v1/auth/logout', json={}, headers=X).json()['redirection'] == BASE + '/'
    c.put('/api/v1/access/oidc', json={'actif': False}, headers=H)
    assert c.get('/auth/oidc', follow_redirects=False).status_code == 400
    c.__exit__(None, None, None)
    socle.stock.fermer()


def _emis(f):
    """Garde les id_token signés par le fournisseur simulé (pour les retrouver, ou non, ailleurs)."""
    jetons, origine = [], f.jeton
    f.jeton = lambda q: jetons.append(origine(q)) or jetons[-1]
    return jetons


def _requete_fin(url):
    return dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(url).query))


def test_deconnexion_id_token_hint(tmp_path):
    """RP-Initiated Logout 1.0 § 2 : id_token de la session (tel que reçu et vérifié) envoyé en id_token_hint avec
    client_id et post_logout_redirect_uri ; gardé côté serveur seulement (ni cookie, ni réponse, ni audit)."""
    f, socle, c = _pret(tmp_path)
    jetons = _emis(f)
    assert _connexion(c, f).status_code == 302
    idt = jetons[-1]
    cookie = c.cookies.get(socle.appli.cookie)
    assert cookie and idt not in cookie and idt not in base64.urlsafe_b64decode(cookie.split('.')[0] + '==').decode()
    moi = c.get('/api/v1/me')
    assert moi.status_code == 200 and idt not in moi.text and 'sid' not in moi.json() and 'session' not in moi.json()
    assert len(socle.acces._fins) == 1
    r = c.post('/api/v1/auth/logout', json={}, headers=X).json()['redirection']
    assert r.startswith('https://id.exemple.lan/logout?')
    assert _requete_fin(r) == {'id_token_hint': idt, 'client_id': 'essai', 'post_logout_redirect_uri': BASE + '/'}
    assert idt not in json.dumps(socle.audit.lister(limite=200))
    assert socle.acces._fins == {}                                  # session détruite = jeton oublié
    # même cookie rejoué après la déconnexion : session refusée, plus rien à fermer chez le fournisseur
    c.cookies.set(socle.appli.cookie, cookie)
    assert c.get('/api/v1/me').status_code == 401
    assert c.post('/api/v1/auth/logout', json={}, headers=X).json()['redirection'] == BASE + '/'
    c.__exit__(None, None, None)
    socle.stock.fermer()


def test_deconnexion_sans_id_token_garde(tmp_path):
    """Session d'avant (cookie sans référence), redémarrage, jeton trop long, test et ré-authentification : URL de
    déconnexion sans hint ; fermeture des sessions = jetons oubliés."""
    f, socle, c = _pret(tmp_path)
    jetons = _emis(f)
    acc = socle.acces
    # session ouverte avant la correction : cookie sans « sid »
    from ksocle.admin.acces import Identite
    c.cookies.set(socle.appli.cookie, acc.cookie_session(Identite('alice', 'admin', 'oidc', ['dl-essai-admins'])))
    r = c.post('/api/v1/auth/logout', json={}, headers=X).json()['redirection']
    assert r.startswith('https://id.exemple.lan/logout?') and 'id_token_hint' not in _requete_fin(r)
    # redémarrage du service (mémoire perdue)
    assert _connexion(c, f).status_code == 302
    acc._fins.clear()
    r = c.post('/api/v1/auth/logout', json={}, headers=X).json()['redirection']
    assert 'id_token_hint' not in _requete_fin(r)
    # fermeture de toutes les sessions (reset-admin)
    assert _connexion(c, f).status_code == 302 and len(acc._fins) == 1
    acc.fermer_sessions()
    assert acc._fins == {}
    # id_token anormalement long : pas gardé
    assert acc._garder_fin('x' * 8193) is None and acc._garder_fin('') is None and acc._garder_fin(None) is None
    assert 'id_token_hint' not in acc.oidc_deconnexion(BASE, 'x' * 8193)
    # « Tester la connexion » n'ouvre aucune session et ne garde aucun jeton
    code, etat = f.autoriser(c.post('/api/v1/access/oidc/trial', json={}, headers=H).json()['url'])
    assert c.get('/auth/callback', params={'code': code, 'state': etat}, follow_redirects=False).status_code == 200
    assert c.get('/api/v1/access/oidc/trial', headers=H).json()['ok'] and acc._fins == {}
    assert all(j not in json.dumps(socle.audit.lister(limite=200)) for j in jetons)
    c.__exit__(None, None, None)
    socle.stock.fermer()


# ---------------------------------------------------------------------- « Tester la connexion »
def test_tester_la_connexion_aller_retour(tmp_path, caplog):
    from fastapi.testclient import TestClient
    caplog.set_level(logging.DEBUG)
    f = Fournisseur('https://id.exemple.lan', {'preferred_username': 'alice', 'groups': ['g-1', 'g-2'], 'sid': 'S'})
    app, socle = _socle(tmp_path, f)
    jetons = []
    vrai = f.jeton
    f.jeton = lambda q: jetons.append(vrai(q)) or jetons[-1]
    with TestClient(app, base_url=BASE, headers=FR) as c:
        # réglage inactif, sans groupe : le test sert justement à trouver les groupes
        assert c.put('/api/v1/access/oidc', json={'emetteur': f.emetteur, 'secret': SECRET, 'url_publique': BASE},
                     headers=H).status_code == 200
        assert c.get('/api/v1/access/oidc/trial', headers=H).status_code == 404
        url = c.post('/api/v1/access/oidc/trial', json={}, headers=H).json()['url']
        assert 'prompt=login' in url
        assert c.get('/api/v1/access/oidc/trial', headers=H).json() == {'attente': True}
        code, etat = f.autoriser(url)
        r = c.get('/auth/callback', params={'code': code, 'state': etat}, follow_redirects=False)
        assert r.status_code == 200 and 'text/html' in r.headers['content-type'] and 'set-cookie' not in r.headers
        res = c.get('/api/v1/access/oidc/trial', headers=H).json()
        assert res['ok'] and res['utilisateur'] == 'alice' and res['groupes'] == ['g-1', 'g-2'] and res['role'] is None
        assert res['claims_groupes'] == ['groups'] and 'aucun_role' in res['avertissements']
        assert res['claims']['nonce'] == '•••' and res['claims']['sid'] == '•••'
        tout = json.dumps(res)
        assert jetons and jetons[-1] not in tout and jetons[-1].split('.')[1] not in tout and 'acces-opaque' not in tout
        assert c.get('/api/v1/access/oidc/trial', headers=H).status_code == 404          # lu une seule fois
        assert c.get('/api/v1/me').status_code == 401                                    # aucune session ouverte
        # annulation chez le fournisseur : motif renvoyé au test
        url = c.post('/api/v1/access/oidc/trial', json={}, headers=H).json()['url']
        _, etat = f.autoriser(url)
        r = c.get('/auth/callback', params={'error': 'access_denied', 'state': etat}, follow_redirects=False)
        assert r.status_code == 200
        res = c.get('/api/v1/access/oidc/trial', headers=H).json()
        assert res['ok'] is False and 'access_denied' in res['detail']
    # jeton jamais journalisé ni écrit dans l'audit
    assert all(jetons[0] not in r.getMessage() for r in caplog.records)
    assert jetons[0] not in json.dumps(socle.audit.lister(limite=50))
    assert 'access.oidc_test' in [e['action'] for e in socle.audit.lister(limite=50)['entrees']]
    socle.stock.fermer()


def test_tester_la_connexion_reserve_au_demandeur(tmp_path):
    from fastapi.testclient import TestClient
    f = Fournisseur('https://id.exemple.lan', {'groups': ['g']})
    app, socle = _socle(tmp_path, f)
    with TestClient(app, base_url=BASE, headers=FR) as c:
        c.put('/api/v1/access/oidc', json={'emetteur': f.emetteur, 'secret': SECRET, 'url_publique': BASE}, headers=H)
        url = c.post('/api/v1/access/oidc/trial', json={}, headers=H).json()['url']
        code, etat = f.autoriser(url)
        c.get('/auth/callback', params={'code': code, 'state': etat}, follow_redirects=False)
        # un autre administrateur (compte local) ne lit pas le résultat du premier
        mdp = 'un-long-mot-de-passe'
        c.post('/api/v1/access/local', json={'username': 'autre', 'password': mdp, 'confirmation': mdp,
                                             'role': 'admin'}, headers=H)
        c.post('/api/v1/auth/login', json={'username': 'autre', 'password': mdp}, headers=X)
        assert c.get('/api/v1/access/oidc/trial', headers=X).status_code == 404
        assert c.get('/api/v1/access/oidc/trial', headers=H).json()['ok'] is True
        # sans droit administrateur : refus
        c.post('/api/v1/access/local', json={'username': 'lecteur', 'password': mdp, 'confirmation': mdp,
                                             'role': 'reader'}, headers=H)
        c.post('/api/v1/auth/login', json={'username': 'lecteur', 'password': mdp}, headers=X)
        assert c.post('/api/v1/access/oidc/trial', json={}, headers=X).status_code == 403
    socle.stock.fermer()


def test_assistant_premier_demarrage_oidc(tmp_path):
    from fastapi.testclient import TestClient
    f = Fournisseur('https://id.exemple.lan', {'preferred_username': 'alice', 'groups': ['dl-essai-admins']})
    app, socle = _socle(tmp_path, f)
    with TestClient(app, base_url=BASE, headers=FR) as c:
        st = c.get('/api/v1/setup/status').json()
        assert 'access' in st['steps'] and [x['id'] for x in st['oidc_fournisseurs']][-1] == 'autre'
        s = c.post('/api/v1/setup/start', json={'code': socle.acces.code_enrolement()}, headers=X).json()['session']
        mdp = 'un-long-mot-de-passe'
        c.post('/api/v1/setup/account', json={'session': s, 'username': 'admin', 'password': mdp,
                                              'confirmation': mdp, 'totp': False}, headers=X)
        assert c.post('/api/v1/setup/access/trial', json={'session': 'faux'}, headers=X).status_code == 400
        r = c.put('/api/v1/setup/access', json={'session': s, 'oidc': {
            'fournisseur': 'pocketid', 'emetteur': f.emetteur, 'secret': SECRET, 'url_publique': BASE}}, headers=X)
        assert r.status_code == 200 and r.json()['access']['oidc']['fournisseur'] == 'pocketid'
        url = c.post('/api/v1/setup/access/trial', json={'session': s}, headers=X).json()['url']
        code, etat = f.autoriser(url)
        assert c.get('/auth/callback', params={'code': code, 'state': etat}, follow_redirects=False).status_code == 200
        res = c.post('/api/v1/setup/access/trial/result', json={'session': s}, headers=X).json()
        assert res['groupes'] == ['dl-essai-admins'] and res['utilisateur'] == 'alice'
        r = c.put('/api/v1/setup/access', json={'session': s, 'oidc': {'actif': True, 'groupes_admin': res['groupes']}},
                  headers=X)
        assert r.status_code == 200 and r.json()['access']['methodes']['oidc'] is True
        audit = [e for e in socle.audit.lister(limite=50)['entrees'] if e['action'] == 'access.oidc']
        assert audit and SECRET not in json.dumps(audit)
    socle.stock.fermer()


# ---------------------------------------------------------------------- revue de sécurité (3 experts, 2026-12-27)
def test_login_csrf_lien_de_retour_d_un_autre_navigateur(tmp_path):
    """L'attaquant commence SA connexion et envoie le lien de retour à la victime : refusé (state lié au navigateur)."""
    from fastapi.testclient import TestClient
    f, socle, attaquant = _pret(tmp_path)
    r = attaquant.get('/auth/oidc', follow_redirects=False)
    assert 'samesite=lax' in r.headers['set-cookie'].lower() and 'path=/auth/' in r.headers['set-cookie'].lower()
    code, etat = f.autoriser(r.headers['location'])
    with TestClient(attaquant.app, base_url=BASE, headers=FR) as victime:
        msg = _erreur(victime, victime.get('/auth/callback', params={'code': code, 'state': etat}, follow_redirects=False))
        assert 'invalide' in msg and victime.get('/api/v1/me').status_code == 401
    # le state n'est pas consommé par l'essai de la victime : le vrai navigateur termine sa connexion
    assert attaquant.get('/auth/callback', params={'code': code, 'state': etat},
                         follow_redirects=False).headers['location'] == '/'
    attaquant.__exit__(None, None, None)
    socle.stock.fermer()


def test_groupes_chemin_complet_hors_keycloak():
    from ksocle.admin.acces import role_oidc
    cfg = {'groupes_admin': ['dl-essai-admins'], 'groupes_operateur': [], 'groupes_lecture': ['kadmins']}
    for f, attendu in (('autre', None), ('okta', None), ('keycloak', 'admin')):
        assert role_oidc(['equipe-libre/dl-essai-admins'], {**cfg, 'fournisseur': f}) == attendu, f
    assert role_oidc(['/dl-essai-admins'], {**cfg, 'fournisseur': 'autre'}) == 'admin'
    assert role_oidc(['//dl-essai-admins'], {**cfg, 'fournisseur': 'autre'}) is None
    assert role_oidc(['DL-Essai-Admins'], {**cfg, 'fournisseur': 'autre'}) == 'admin'
    assert role_oidc(['\u212aadmins'], {**cfg, 'fournisseur': 'autre'}) == 'reader'      # NFKC des deux côtés


@pytest.mark.parametrize('verifie', [None, 'false', 0, False])
def test_email_non_verifie_jamais_un_groupe(verifie):
    c = {'email': 'alice@exemple.fr'}
    if verifie is not None:
        c['email_verified'] = verifie
    assert O.groupes_des_claims(c, {'claim_groupes': 'email'}) == ([], [])
    assert O.groupes_des_claims({'email': 'exemple.fr', 'email_verified': True}, {'claim_groupes': 'email'})[0] == []


def test_deni_de_service_etats_par_adresse(tmp_path):
    f, socle, c = _pret(tmp_path)
    acc = socle.acces
    for _ in range(1100):
        acc.oidc_url(BASE, '/', liaison='a' * 43, ip='203.0.113.9')
    assert len(acc._etats) == 20                                 # 20 au plus pour une adresse
    assert _connexion(c, f).headers['location'] == '/'           # les autres se connectent toujours
    c.__exit__(None, None, None)
    socle.stock.fermer()


def test_decouverte_en_echec_gardee_60_s(tmp_path):
    from fastapi.testclient import TestClient
    appels = []

    def panne(req):
        appels.append(str(req.url))
        return httpx.Response(503)
    app, socle = _socle(tmp_path, panne)
    socle.stock.poser('oidc', {'actif': True, 'fournisseur': 'autre', 'emetteur': 'https://id.exemple.lan',
                               'url_publique': BASE, 'groupes_admin': ['g']})
    with TestClient(app, base_url=BASE) as c:
        for _ in range(5):
            assert c.get('/auth/oidc', follow_redirects=False).status_code == 503
    assert len(appels) == 1
    socle.stock.fermer()


def test_reponse_trop_grande_et_point_http(tmp_path):
    f, socle, c = _pret(tmp_path)
    vrai = f.__call__

    def gros(req):
        if str(req.url).endswith('/jwks'):
            return httpx.Response(200, content=b'{"keys": [' + b' ' * (2 << 20) + b']}')
        return vrai(req)
    socle.acces.transport_oidc = httpx.MockTransport(gros)
    socle.acces._meta.clear()
    assert 'trop grande' in _erreur(c, _connexion(c, f))
    socle.acces.transport_oidc = httpx.MockTransport(f)
    meta = f.meta
    f.meta = lambda: {**meta(), 'token_endpoint': 'http://idp-distant.exemple.lan/token'}
    socle.acces._meta.clear()
    r = c.post('/api/v1/access/oidc/test', json={}, headers=H)
    assert r.status_code == 503 and r.json()['key'] == 'acces.oidc_annonce_point'
    c.__exit__(None, None, None)
    socle.stock.fermer()


def test_jwks_mal_forme_cle_enc_et_sans_kid(tmp_path):
    f, socle, c = _pret(tmp_path)
    jwk = f.jwk
    f.jwk = lambda: 'x'                                            # élément non objet : 503 lisible, jamais 500
    assert c.post('/api/v1/access/oidc/test', json={}, headers=H).status_code == 503
    # id_token sans « kid » ; JWKS : clé de chiffrement (écartée), clé EC (inutilisable en RS256), bonne clé RSA
    autre = json.loads(jwt.algorithms.ECAlgorithm.to_jwk(ec.generate_private_key(ec.SECP256R1()).public_key()))
    bonne = {k: v for k, v in jwk().items() if k != 'kid'}
    f.jwk = None
    vrai = f.__call__

    def appel(req):
        if str(req.url).endswith('/jwks'):
            return httpx.Response(200, json={'keys': [{**bonne, 'use': 'enc'}, autre, bonne]})
        return vrai(req)
    socle.acces.transport_oidc = httpx.MockTransport(appel)
    socle.acces._meta.clear()
    f.jeton = lambda q: jwt.encode({'iss': f.emetteur, 'aud': 'essai', 'sub': 'u', 'iat': int(time.time()),
                                    'exp': int(time.time()) + 60, 'nonce': q['nonce'],
                                    'groups': ['dl-essai-admins']}, f.cle, algorithm='RS256')
    assert _connexion(c, f).headers['location'] == '/'
    c.__exit__(None, None, None)
    socle.stock.fermer()


def test_azp_present_et_iss_exige(tmp_path):
    f, socle, c = _pret(tmp_path)
    f.surcharge = {'azp': 'autre-client'}
    assert 'azp' in _erreur(c, _connexion(c, f))
    f.surcharge = {}
    meta = f.meta
    f.meta = lambda: {**meta(), 'authorization_response_iss_parameter_supported': True}
    socle.acces._meta.clear()
    assert 'invalide' in _erreur(c, _connexion(c, f))                 # iss annoncé mais absent du retour
    r = c.get('/auth/oidc', follow_redirects=False)
    code, etat = f.autoriser(r.headers['location'])
    r = c.get('/auth/callback', params={'code': code, 'state': etat, 'iss': f.emetteur}, follow_redirects=False)
    assert r.headers['location'] == '/'
    c.__exit__(None, None, None)
    socle.stock.fermer()


def test_erreur_du_retour_jamais_reflechie(tmp_path):
    f, socle, c = _pret(tmp_path)
    r = c.get('/auth/callback', params={'error': '<b>Appelez le 0800</b>'}, follow_redirects=False)
    assert '0800' not in _erreur(c, r)
    assert 'access_denied' in _erreur(c, c.get('/auth/callback', params={'error': 'access_denied'}, follow_redirects=False))
    c.__exit__(None, None, None)
    socle.stock.fermer()


def test_secret_garde_si_refus_efface_si_public_et_audit_masque(tmp_path):
    f, socle, c = _pret(tmp_path)
    r = c.put('/api/v1/access/oidc', json={'secret': ''}, headers=H)              # client actif : refus…
    assert r.status_code == 422 and socle.acces.lire_secret('oidc-client-secret') == SECRET      # …secret intact
    r = c.put('/api/v1/access/oidc', json={'type_client': 'public', 'client_secret': SECRET}, headers=H)
    assert r.status_code == 200 and r.json()['oidc']['secret_defini'] is False
    assert not socle.acces.lire_secret('oidc-client-secret')
    assert SECRET not in json.dumps(socle.audit.lister(limite=50))
    c.__exit__(None, None, None)
    socle.stock.fermer()


def test_cookie_de_session_borne_aux_groupes_utiles(tmp_path):
    f, socle, c = _pret(tmp_path)
    f.claims = {'groups': [f'{i:08x}-0000-0000-0000-000000000000' for i in range(150)] + ['dl-essai-admins']}
    assert _connexion(c, f).headers['location'] == '/'
    assert all(len(v) < 1000 for v in c.cookies.values())         # 151 groupes reçus, 1 seul gardé
    assert c.get('/api/v1/me').json()['role'] == 'admin'
    c.__exit__(None, None, None)
    socle.stock.fermer()
