# SPDX-License-Identifier: AGPL-3.0-or-later
"""Un secret enregistré n'est jamais envoyé à un autre serveur que le sien (revue de l'administration commune, APP-8) ; la
prolongation d'une session ne remplace jamais celle que la route vient d'ouvrir ou de fermer (APP-9)."""
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from ksocle.admin import Appli, Socle
from ksocle.admin import acces as module_acces
from ksocle.admin.messages import Refus

H = {'X-Requested-With': 'essai'}
MDP = 'un-mot-de-passe-long'
SMTP = {'actif': True, 'serveur': 'smtp.exemple.lan', 'port': 587, 'securite': 'starttls', 'auth': 'login', 'utilisateur': 'alerte',
        'expediteur': 'a@exemple.lan', 'destinataires': ['b@exemple.lan']}
AD = {'actif': True, 'serveurs': ['ldaps://dc1.exemple.lan:636'], 'base_dn': 'dc=exemple,dc=lan', 'compte_liaison': 'svc@exemple.lan',
      'groupes_admin': ['admins'], 'mot_de_passe': 'secret-ad'}
OIDC = {'actif': True, 'emetteur': 'https://id.exemple.lan/realms/a', 'client_id': 'essai', 'secret': 'secret-oidc',
        'groupes_admin': ['admins'], 'url_publique': 'https://essai.exemple.lan'}


@pytest.fixture
def s(tmp_path):
    return Socle(Appli('essai', '1.0.0', tmp_path, tmp_path / 'e.db'))


@pytest.mark.parametrize('change', [{'serveur': 'pirate.example'}, {'port': 2525}, {'securite': 'aucune'}, {'verifier_tls': False}])
def test_smtp(s, change):
    s.alertes.poser(SMTP)
    s.alertes.poser_secret('secret-smtp')
    s.alertes.poser({'destinataires': ['c@exemple.lan'], 'utilisateur': 'autre'})
    assert s.acces.lire_secret('smtp-password') == 'secret-smtp'
    s.alertes.poser(change)
    assert not s.acces.lire_secret('smtp-password')


def test_ad(s):
    s.acces.poser_ad(AD)
    s.acces.poser_ad({'groupes_lecture': ['tous']})
    for change in ({'serveurs': ['ldaps://pirate.example']}, {'verifier_tls': False}):
        with pytest.raises(Refus) as e:
            s.acces.poser_ad(change)
        assert e.value.cle == 'acces.ad_mdp_cible' and s.acces.ad_cfg()['serveurs'] == AD['serveurs']
    s.acces.poser_ad({'serveurs': ['ldaps://dc2.exemple.lan'], 'mot_de_passe': 'autre'})
    s.acces.poser_ad({'actif': False, 'serveurs': ['ldaps://dc3.exemple.lan']})
    assert not s.acces.lire_secret('ad-liaison')


def test_oidc(s):
    s.acces.poser_oidc(OIDC)
    s.acces.poser_oidc({'nom_affiche': 'Entreprise'})
    with pytest.raises(Refus):
        s.acces.poser_oidc({'emetteur': 'https://pirate.example'})
    assert s.acces.lire_secret('oidc-client-secret') == 'secret-oidc'


def test_sauvegarde(s):
    d = {'type': 'sftp', 'serveur': 'nas.exemple.lan', 'port': 22, 'utilisateur': 'svc', 'chemin': 'a', 'empreinte': 'SHA256:' + 'A' * 43}
    s.sauvegarde.poser({'destination': d, 'mot_de_passe': 'secret-nas'})
    assert s.sauvegarde._destination({'chemin': 'b'})[0]['chemin'] == 'b'
    for change in ({'serveur': 'pirate.example'}, {'port': 2222}, {'empreinte': ''}):
        with pytest.raises(Refus) as e:
            s.sauvegarde._destination(change)
        assert e.value.cle == 'appbackup.dest_mdp'
    s.sauvegarde._destination({'serveur': 'autre.exemple.lan'}, 'saisi')
    s.sauvegarde.poser({'destination': {'empreinte': ''}})
    assert not s.sauvegarde.publique()['mot_de_passe_defini']


def test_import_avec_secrets(s, tmp_path):
    """Configuration d'une autre machine : ses secrets l'accompagnent ; sans eux, ceux en place ne servent pas ailleurs."""
    (tmp_path / 'b').mkdir()
    b = Socle(Appli('essai', '1.0.0', tmp_path / 'b', tmp_path / 'b' / 'e.db'))
    for x, dc in ((s, 'dc1'), (b, 'dc9')):
        x.acces.poser_ad({**AD, 'serveurs': [f'ldaps://{dc}.exemple.lan'], 'mot_de_passe': dc})
        x.alertes.poser({**SMTP, 'serveur': f'{dc}.exemple.lan'})
        x.alertes.poser_secret('smtp-' + dc)
    from ksocle.admin.acces import Identite
    moi = Identite('chef', 'admin', 'local')
    phrase = 'phrase-de-passe-longue'
    avec, sans = b.config.exporter(phrase), b.config.exporter(None)
    with pytest.raises(Refus):
        s.config.appliquer(s.config.apercu(sans, None)['id'], moi, '')
    assert s.acces.lire_secret('ad-liaison') == 'dc1' and s.acces.lire_secret('smtp-password') == 'smtp-dc1'
    assert s.alertes.cfg()['serveur'] == 'dc1.exemple.lan'
    s.config.appliquer(s.config.apercu(avec, phrase)['id'], moi, '')
    assert s.acces.lire_secret('ad-liaison') == 'dc9' and s.acces.lire_secret('smtp-password') == 'smtp-dc9'


def test_session_prolongee_ne_remplace_pas_la_nouvelle(s, monkeypatch):
    app = FastAPI()
    s.installer(app)
    s.acces.creer_local('chef', MDP, 'admin', False)
    c = TestClient(app, base_url='https://essai.exemple')
    assert c.post('/api/v1/auth/login', json={'username': 'chef', 'password': MDP}, headers=H).status_code == 200
    vrai = module_acces.time.time
    monkeypatch.setattr(module_acces.time, 'time', lambda: vrai() + 300)
    r = c.post('/api/v1/me/password', json={'current': MDP, 'password': MDP + '2', 'confirmation': MDP + '2'}, headers=H)
    assert r.status_code == 200 and len(r.headers.get_list('set-cookie')) == 1
    assert c.get('/api/v1/me').status_code == 200
    monkeypatch.setattr(module_acces.time, 'time', lambda: vrai() + 600)
    r = c.post('/api/v1/access/sessions/revoke', json={'reauth_password': MDP + '2'}, headers=H)
    if r.status_code == 200:
        assert c.get('/api/v1/me').status_code == 200


def test_destination_du_moteur():
    from ksocle.appbackup import mot_de_passe_ailleurs, valider_destination
    v = valider_destination
    smb = v({'type': 'smb', 'hote': 'nas.exemple.lan', 'partage': 'a', 'utilisateur': 'svc'})
    sftp = v({'type': 'sftp', 'hote': 'nas.exemple.lan', 'utilisateur': 'svc', 'empreinte': 'SHA256:' + 'A' * 43})
    assert not mot_de_passe_ailleurs(smb, v({**smb, 'hote': ' nas.exemple.lan ', 'partage': 'b'}))
    assert not mot_de_passe_ailleurs({**sftp, 'empreinte': ''}, sftp)
    assert not mot_de_passe_ailleurs(smb, v({'type': 'nfs', 'hote': 'autre.exemple.lan', 'export': '/a'}))
    for avant, d in ((smb, {**smb, 'hote': 'pirate.example'}), (sftp, {**sftp, 'port': 2222}), (sftp, {**sftp, 'empreinte': ''}), (smb, sftp)):
        assert mot_de_passe_ailleurs(avant, v(d))


def test_audit_des_alertes_sans_secret(s):
    app = FastAPI()
    s.installer(app)
    s.acces.creer_local('chef', MDP, 'admin', False)
    c = TestClient(app, base_url='https://essai.exemple')
    c.post('/api/v1/auth/login', json={'username': 'chef', 'password': MDP}, headers=H)
    r = c.put('/api/v1/alerts', json={**SMTP, 'mot_de_passe': 'secret-smtp', 'password': 'secret-smtp'}, headers=H)
    assert r.status_code == 200
    assert 'secret-smtp' not in str(s.audit.lister()) and 'smtp.exemple.lan' in str(s.audit.lister())


def test_alerte_non_partie_renvoyee(s, monkeypatch):
    s.alertes.poser(SMTP)
    s.alertes.verifier = lambda: [{'cle': 'a', 'code': 'x'}]
    partis, panne = [], [True]

    def envoyer(sujet, texte, c):
        if panne[0]:
            raise Refus(502, 'alertes.serveur')
        partis.append(sujet)
    monkeypatch.setattr(s.alertes, 'envoyer', envoyer)
    s.alertes.tour()
    panne[0] = False
    s.alertes.tour()
    assert not partis                                     # pas à chaque minute
    s.alertes._a_renvoyer['a'] = 0
    s.alertes.tour()
    s.alertes.tour()
    assert partis == ['x'] and s.alertes.problemes()[0]['envoye'] and not s.alertes._a_renvoyer
