# SPDX-License-Identifier: AGPL-3.0-or-later
"""Revue de sécurité de ksocle : double authentification, essais, groupes AD, sessions, jetons, en-têtes."""
import hashlib
import time
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from ksocle import confiance
from ksocle.admin import Appli, Socle, frein
from ksocle.admin import acces as A
from ksocle.admin.acces import hacher, totp_a
from ksocle.admin.config import chiffrer, dechiffrer
from ksocle.admin.messages import Refus

H = {'X-Requested-With': 'essai'}
MDP = 'un-mot-de-passe-long'
FAUX = 'un-mot-de-passe-faux'


def pret(d, **k):
    s = Socle(Appli('essai', '1.0.0', d, d / 'e.db', **k))
    app = FastAPI()
    s.installer(app)
    if not s.acces.lister_locaux():
        s.acces.creer_local('chef', MDP, 'admin', False)
    return s, app


def client(app, ip='192.0.2.1'):
    return TestClient(app, base_url='https://essai.exemple', client=(ip, 5000), headers=H)


def entrer(c, u='chef', mdp=MDP, **k):
    return c.post('/api/v1/auth/login', json={'username': u, 'password': mdp, **k})


# ------------------------------------------------------------------------------------------- double authentification
def test_totp_mot_de_passe_redemande(tmp_path):
    """Session volée : ni activation, ni retrait de la double authentification sans le mot de passe."""
    s, app = pret(tmp_path)
    c, autre = client(app), client(app)
    assert entrer(c).status_code == entrer(autre).status_code == 200
    for corps in ({}, {'password': FAUX}, {'password': None}):
        r = c.post('/api/v1/me/totp/start', json=corps)
        assert r.status_code == 401 and 'totp_secret' not in r.json()
    sec = c.post('/api/v1/me/totp/start', json={'password': MDP}).json()['totp_secret']
    code = lambda d=0: totp_a(sec, int(time.time()) + d)      # noqa: E731
    assert c.post('/api/v1/me/totp/enable', json={'code': code()}).status_code == 401
    assert s.acces.lister_locaux()[0]['totp_etat'] == 'off'
    assert c.post('/api/v1/me/totp/enable', json={'code': code(), 'password': MDP}).status_code == 200
    assert c.get('/api/v1/me').status_code == 200 and autre.get('/api/v1/me').status_code == 401       # autres sessions fermées
    s.acces._frein = frein.Frein()
    assert c.post('/api/v1/me/totp/disable', json={'code': code(30)}).status_code == 401
    assert c.post('/api/v1/me/totp/disable', json={'code': code(30), 'password': MDP}).status_code == 200
    assert c.get('/api/v1/me').json()['totp'] is False


# ------------------------------------------------------------------------------------------- essais
def test_essais_lances_ensemble_tous_comptes(tmp_path, monkeypatch):
    s, app = pret(tmp_path)
    vus = []
    monkeypatch.setattr(A, 'verifier_mdp', lambda *a: (vus.append(1), time.sleep(0.1)) and False)

    def essai(_):
        try:
            s.acces.connexion('chef', FAUX, '', '192.0.2.9')
        except Refus as e:
            return e.code
    with ThreadPoolExecutor(30) as p:
        codes = list(p.map(essai, range(30)))
    assert len(vus) == frein.ESSAIS_MAX and codes.count(429) == 30 - frein.ESSAIS_MAX


def test_reussite_non_comptee(tmp_path):
    s, app = pret(tmp_path)
    c = client(app)
    for _ in range(frein.ESSAIS_MAX + 2):
        assert entrer(c).status_code == 200
        assert c.post('/api/v1/access/sessions/close', json={'confirmation': MDP}).status_code == 200
    assert not s.acces._frein._essais


def test_ipv6_par_reseau():
    f = frein.Frein()
    for i in range(frein.ESSAIS_MAX):
        f.reserver(f'2001:db8:1:2::{i:x}')
    with pytest.raises(Refus):
        f.reserver('2001:db8:1:2:ffff::1')
    f.reserver('2001:db8:1:3::1')
    assert frein.adresse('::ffff:192.0.2.7') == '192.0.2.7' and frein.adresse('fe80::1%eth0') == 'fe80::/64' and frein.adresse('?') == '?'


def test_un_inconnu_ne_ferme_pas_le_compte(tmp_path, monkeypatch):
    """Compte attaqué de partout : chaque adresse n'a plus qu'un essai, l'administrateur entre toujours."""
    s, app = pret(tmp_path)
    poste = client(app)
    assert entrer(poste).status_code == 200                      # navigateur connu
    vrai = A.verifier_mdp
    monkeypatch.setattr(A, 'verifier_mdp', lambda m, h: m == MDP and vrai(m, h))
    for i in range(frein.COMPTE_MAX):
        assert entrer(client(app, f'198.51.100.{i // 2}'), mdp=FAUX).status_code == 401
    pirate = client(app, '203.0.113.5')
    assert [entrer(pirate, mdp=FAUX).status_code for _ in range(3)] == [401, 429, 429]
    assert entrer(client(app, '203.0.113.6'), 'CHEF', FAUX).status_code == 401      # même compte, autre casse
    assert entrer(client(app, '203.0.113.6'), 'CHEF', FAUX).status_code == 429
    assert entrer(client(app, '203.0.113.7')).status_code == 200                    # navigateur neuf, bon mot de passe
    # même adresse que le pirate (proxy) : le navigateur connu garde son propre compteur
    derriere = client(app, '203.0.113.5')
    derriere.cookies = poste.cookies
    assert entrer(derriere).status_code == 200
    # le cookie ne vaut que pour son compte, et ne donne que ses propres essais
    assert not s.acces.connu(poste.cookies['essai_session_connu'], 'autre') and not s.acces.connu('x.é', 'chef')
    assert [entrer(derriere, mdp=FAUX).status_code for _ in range(6)] == [401] * 5 + [429]


def test_codes_totp_limites_par_compte(tmp_path):
    """Mot de passe connu de l'attaquant, adresses nombreuses : les codes sont limités par compte."""
    s, app = pret(tmp_path)
    sec = A.totp_nouveau()
    s.stock.ecrire("UPDATE socle_comptes SET totp_secret=?, totp_etat='on'", (sec,))
    codes = [entrer(client(app, f'198.51.100.{i}'), totp='000000').status_code for i in range(frein.CODE_MAX + 2)]
    assert codes == [401] * frein.CODE_MAX + [429, 429]
    t = entrer(client(app, '203.0.113.9')).json()['ticket']
    assert client(app, '203.0.113.9').post('/api/v1/auth/totp', json={'ticket': t, 'code': '000000'}).status_code == 429


def test_confiance_essais_lances_ensemble(monkeypatch):
    confiance._echecs.clear()
    vus = []
    monkeypatch.setattr(confiance, 'compte_approuve', lambda *a: {'hash': 'x'})
    monkeypatch.setattr(confiance, 'verifier_mdp', lambda *a: (vus.append(1), time.sleep(0.1)) and False)
    with ThreadPoolExecutor(30) as p:
        assert not any(p.map(lambda _: confiance.verifier(None, 'chef', FAUX), range(30)))
    assert len(vus) == confiance.ECHECS_MAX == len(confiance._echecs)
    confiance._echecs.clear()
    monkeypatch.setattr(confiance, 'verifier_mdp', lambda *a: True)
    assert confiance.verifier(None, 'chef', MDP) and not confiance._echecs


# ------------------------------------------------------------------------------------------- Active Directory
def sid(n):
    return b'\x01\x05' + (5).to_bytes(6, 'big') + b''.join(x.to_bytes(4, 'little') for x in (21, 1, 2, 3, n))


class Annuaire:
    """Comptes et groupes simulés ; comprend les trois filtres de ksocle."""

    def __init__(self):
        self.groupes = [('CN=dl-essai-admin,OU=Apps,DC=ex,DC=lan', 'dl-essai-admin', 1001),
                        ('CN=dl-essai-lecture,OU=Apps,DC=ex,DC=lan', 'dl-essai-lecture', 1002)]
        self.server = None
        self.membre, self.actif, self.joignable, self.appels = [], True, True, 0

    def _ad_lier(self, cfg, pool, qui, mdp):
        if not self.joignable:
            raise Refus(503, 'acces.ad_injoignable', e='muet')
        return self if mdp in (MDP, 'liaison') else None

    def unbind(self):
        pass

    def search(self, base, filtre, portee, attributes=None, size_limit=0):
        self.appels += 1
        if 'objectClass=user' in filtre:
            assert 'accountExpires' in filtre and 'userAccountControl' in filtre
            self.entries = [SimpleNamespace(entry_dn='CN=Carole,DC=ex,DC=lan', entry_attributes_as_dict={'sAMAccountName': ['Carole']})] * self.actif
            return
        l = self.groupes if 'sAMAccountName=' in filtre else self.membre
        if 'sAMAccountName=' in filtre:
            nom = filtre.split('sAMAccountName=')[1].rstrip(')')
            l = [g for g in l + self.membre if g[1].lower() == nom.lower()]
        self.entries = [SimpleNamespace(entry_dn=d, entry_attributes_as_dict={'cn': [d[3:].split(',')[0]], 'sAMAccountName': [n]},
                                        entry_raw_attributes={'objectSid': [sid(r)]}) for d, n, r in dict.fromkeys(l)]


def annuaire(s, admin=('dl-essai-admin',), lecture=('dl-essai-lecture',)):
    a = Annuaire()
    s.acces._ad_lier = a._ad_lier
    s.acces.poser_ad({'actif': True, 'serveurs': ['ldaps://dc.exemple.lan'], 'base_dn': 'DC=ex,DC=lan', 'compte_liaison': 'svc',
                      'mot_de_passe': 'liaison', 'groupes_admin': list(admin), 'groupes_lecture': list(lecture)})
    return a


@pytest.mark.parametrize('dn, nom', [('CN=dl-essai-admin,OU=Equipe,DC=ex,DC=lan', 'projet-x'),
                                     ('CN=zz/dl-essai-admin,OU=Equipe,DC=ex,DC=lan', 'zz/dl-essai-admin'),
                                     ('CN=x,OU=Equipe,DC=ex,DC=lan', 'x/dl-essai-admin')])
def test_ad_homonyme_refuse(tmp_path, dn, nom):
    """Groupe créé ailleurs avec le même cn, ou un nom « x/<groupe> » : aucun rôle."""
    s, app = pret(tmp_path)
    a = annuaire(s)
    a.membre = [(dn, nom, 4242)]
    r = entrer(client(app), 'carole')
    assert r.status_code == 403 and r.json()['key'] == 'auth.ad_groupe'


@pytest.mark.parametrize('regle', ['dl-essai-admin', 'DL-Essai-Admin', 'S-1-5-21-1-2-3-1001', 's-1-5-21-1-2-3-1001',
                                   'cn=DL-essai-admin, ou=apps, dc=ex, dc=lan'])
def test_ad_nom_dn_ou_sid(tmp_path, regle):
    s, app = pret(tmp_path)
    a = annuaire(s, (regle,))
    a.membre = a.groupes[:1]
    assert entrer(client(app), 'carole').json()['role'] == 'admin'
    r = s.acces.ad_tester('carole', MDP)
    assert r['groupes'] == ['dl-essai-admin'] and r['reconnus'] == [regle] and r['role'] == 'admin'


def test_ad_nom_porte_par_deux_groupes(tmp_path):
    """Plusieurs domaines sous la même base : un nom qui désigne deux groupes ne donne rien, son SID oui."""
    s, app = pret(tmp_path)
    a = annuaire(s)
    a.membre = [('CN=dl-essai-admin,DC=fille,DC=ex,DC=lan', 'dl-essai-admin', 7)]
    assert entrer(client(app), 'carole').status_code == 403


def test_ad_role_relu(tmp_path, monkeypatch):
    s, app = pret(tmp_path)
    a = annuaire(s)
    a.membre = a.groupes[:1]
    c = client(app)
    assert entrer(c, 'carole').json()['role'] == 'admin'
    n = a.appels
    assert c.get('/api/v1/me').json()['role'] == 'admin' and a.appels == n           # pas une lecture par requête
    vrai = time.time
    decale = lambda d: monkeypatch.setattr(A.time, 'time', lambda: vrai() + d)        # noqa: E731
    a.membre = a.groupes[1:]
    decale(A.AD_RELIRE + 1)
    assert c.get('/api/v1/me').json()['role'] == 'reader'
    a.joignable = False                                                             # annuaire en panne : tenu une heure
    decale(2 * A.AD_RELIRE + 2)
    assert c.get('/api/v1/me').json()['role'] == 'reader'
    decale(A.AD_RELIRE + A.AD_GRACE + 2)
    assert c.get('/api/v1/me').status_code == 401
    a.joignable, a.actif = True, False                                              # compte désactivé
    decale(A.AD_RELIRE + A.AD_GRACE + 70)
    assert c.get('/api/v1/me').status_code == 401


def test_ad_reglage_change_relu(tmp_path):
    s, app = pret(tmp_path)
    a = annuaire(s)
    a.membre = a.groupes[1:]
    c = client(app)
    assert entrer(c, 'carole').json()['role'] == 'reader'
    s.acces.poser_ad({'groupes_operateur': ['dl-essai-lecture'], 'groupes_lecture': []})
    assert c.get('/api/v1/me').json()['role'] == 'operator'
    s.acces.poser_ad({'groupes_operateur': ['autre']})
    assert c.get('/api/v1/me').status_code == 401


def test_sid():
    assert A.sid_texte(sid(1001)) == 'S-1-5-21-1-2-3-1001' and A.sid_texte(b'\x01\x05abc') == '' == A.sid_texte(b'')


# ------------------------------------------------------------------------------------------- sessions, comptes, jetons
def test_session_oidc_plus_courte(tmp_path, monkeypatch):
    s, app = pret(tmp_path)
    s.stock.poser('oidc', {'actif': True, 'groupes_admin': ['admins']})
    c = client(app)
    c.cookies.set('essai_session', s.acces.cookie_session(A.Identite('carole', 'admin', 'oidc', ['admins'])))
    vrai = time.time
    for h, code in ((0, 200), (2, 200), (3.9, 200), (4.1, 401)):
        monkeypatch.setattr(A.time, 'time', lambda h=h: vrai() + h * 3600)
        assert c.get('/api/v1/me').status_code == code, h


def test_compte_inconnu_meme_calcul(tmp_path, monkeypatch):
    s, app = pret(tmp_path)
    couts = []
    vrai = hashlib.scrypt
    monkeypatch.setattr(hashlib, 'scrypt', lambda *a, **k: couts.append((k['n'], k['r'], k['p'])) or vrai(*a, **k))
    for u in ('chef', 'personne'):
        couts.append(u)
        assert entrer(client(app), u, FAUX).status_code == 401
    assert couts == ['chef', (2 ** 15, 8, 3), 'personne', (2 ** 15, 8, 3)]


@pytest.mark.parametrize('revoquer', [True, False])
def test_jetons_d_un_compte_supprime(tmp_path, revoquer):
    s, app = pret(tmp_path)
    s.acces.creer_local('parti', MDP, 'admin', False)
    j = s.acces.creer_jeton(A.Identite('parti', 'admin', 'local'), 'ci', 'admin', 30)
    reste = s.acces.creer_jeton(A.Identite('chef', 'admin', 'local'), 'autre', 'admin', 30)
    c = client(app)
    entrer(c)
    r = c.request('DELETE', '/api/v1/access/local/parti', json={'confirmation': MDP, **({'revoke_tokens': True} if revoquer else {})})
    assert r.status_code == 200
    passe = lambda x: client(app).get('/api/v1/me', headers={'Authorization': 'Bearer ' + x['valeur']}).status_code      # noqa: E731
    assert passe(j) == (401 if revoquer else 200) and passe(reste) == 200
    d = s.stock.lire("SELECT detail FROM socle_audit WHERE action='account.delete'")[0][0]
    assert ('jetons_revoques' if revoquer else 'jetons_gardes') in d and 'ci' in d


def test_empreinte_relevee_a_la_connexion(tmp_path, monkeypatch):
    s, app = pret(tmp_path)
    monkeypatch.setattr(A, 'SCRYPT', (15, 8, 1))
    ancienne = hacher(MDP)
    monkeypatch.undo()
    assert ancienne.startswith('scrypt$15$8$1$') and hacher(MDP).startswith('scrypt$15$8$3$')
    s.stock.ecrire('UPDATE socle_comptes SET hash=?', (ancienne,))
    lire = lambda: s.stock.lire('SELECT hash FROM socle_comptes')[0][0]      # noqa: E731
    assert entrer(client(app), mdp=FAUX).status_code == 401 and lire() == ancienne
    c = client(app)
    assert entrer(c).status_code == 200 and lire().startswith('scrypt$15$8$3$') and c.get('/api/v1/me').status_code == 200
    neuve = lire()
    assert entrer(client(app)).status_code == 200 and lire() == neuve


def test_export_chiffre_cout_releve_ancien_relu(monkeypatch):
    b = chiffrer('une-phrase-de-passe', {'a': 1})
    assert b['p'] == 3 and dechiffrer('une-phrase-de-passe', b) == {'a': 1}
    from ksocle.admin import config
    vrai = config._cle
    monkeypatch.setattr(config, '_cle', lambda phrase, sel, p=1: vrai(phrase, sel, p))
    ancien = {k: v for k, v in chiffrer('une-phrase-de-passe', {'a': 2}).items() if k != 'p'}
    monkeypatch.undo()
    assert dechiffrer('une-phrase-de-passe', ancien) == {'a': 2}
    for p in (2, 99, True, '3'):
        with pytest.raises(Refus):
            dechiffrer('une-phrase-de-passe', {**b, 'p': p})


# ------------------------------------------------------------------------------------------- rôles, défauts, en-têtes
def test_prefixe_de_role_avec_frontiere(tmp_path):
    s, _ = pret(tmp_path)
    s.regles += [(None, '/api/v1/plans/', 'operator')]
    for chemin, role in (('/api/v1/messages/3', 'admin'), ('/api/v1/media', 'admin'), ('/api/v1/me', 'reader'), ('/api/v1/me/password', 'reader'),
                         ('/api/v1/plans', 'admin'), ('/api/v1/plans/4', 'operator'), ('/api/v1/plansecret', 'admin')):
        assert s.role_requis('DELETE', chemin) == role, chemin


def test_confirmer_acces_par_defaut(tmp_path):
    s, app = pret(tmp_path)
    assert s.appli.confirmer_acces is True
    c = client(app)
    entrer(c)
    corps = {'username': 'intrus', 'password': MDP, 'confirmation': MDP, 'role': 'admin'}
    assert c.post('/api/v1/access/local', json=corps).status_code == 401
    assert c.post('/api/v1/access/local', json={**corps, 'reauth_password': MDP}).status_code == 200


def test_motif_oidc_jamais_lu_dans_l_adresse(tmp_path):
    _, app = pret(tmp_path)
    c = client(app)
    assert 'erreur_retour' not in c.get('/api/v1/auth/methods?erreur=Appelez+le+0123').json()
    v = c.get('/auth/callback?error=access_denied&state=x', follow_redirects=False).headers['location']
    assert 'access_denied' not in v
    assert 'access_denied' in c.get('/api/v1/auth/methods' + v[1:]).json()['erreur_retour']


def test_entetes(tmp_path):
    _, app = pret(tmp_path / 'a')
    r = client(app).get('/api/v1/auth/methods')
    csp = r.headers['content-security-policy']
    assert all(x in csp for x in ("base-uri 'none'", "form-action 'self'", "object-src 'none'"))
    assert 'strict-transport-security' not in r.headers                # certificat autosigné : l'administrateur resterait dehors
    _, app = pret(tmp_path / 'b', hsts=True)
    assert client(app).get('/api/v1/auth/methods').headers['strict-transport-security'] == 'max-age=31536000'
    assert 'strict-transport-security' not in TestClient(app, base_url='http://essai.exemple').get('/api/v1/auth/methods').headers


def test_hsts_reglage(monkeypatch, tmp_path):
    monkeypatch.setenv('ESSAI_DONNEES', str(tmp_path))
    assert Appli.depuis_env('essai', '1').hsts is False
    monkeypatch.setenv('ESSAI_HSTS', '1')
    assert Appli.depuis_env('essai', '1').hsts is True


def test_secrets_non_ascii_sans_erreur(tmp_path):
    _, app = pret(tmp_path / 'a', cle_passerelle='cle-test')
    c = client(app)
    for h in ({'Cookie': 'essai_session=abc.é'.encode()}, {'X-Essai-Cle': 'é'.encode()}, {'Cookie': 'essai_session=é.abc'.encode()}):
        assert c.get('/api/v1/me', headers=h).status_code == 401, h
    d = tmp_path / 'b'
    s = Socle(Appli('essai', '1.0.0', d, d / 'e.db'))
    app = FastAPI()
    s.installer(app)
    assert client(app).post('/api/v1/setup/start', json={'code': 'é' * 16}).status_code == 401
