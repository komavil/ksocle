# SPDX-License-Identifier: AGPL-3.0-or-later
"""Page Accès & sécurité à onglets et menu Infrastructure (2026-12-27) : fonctions d'accès proposées par l'appli
(Appli.acces), règles de session et de mot de passe renvoyées par l'API, « Fermer toutes les sessions », routes de
l'assistant avec onglet (#/access?onglet=totp) ; côté page (socle.js sous node) : Ports sous Infrastructure et plus sous
Administration, onglets limités aux fonctions proposées, rôles ARIA tablist / tab / tabpanel."""
import json
import shutil
import subprocess
from pathlib import Path

import pytest

import ksocle
from ksocle.admin.acces import FONCTIONS, fonctions_acces
from ksocle.assistant import Etape

pytest.importorskip('fastapi')
pytest.importorskip('httpx')

WEB = Path(ksocle.chemin_web()) / 'socle'
H = {'X-Essai-Cle': 'cle-test', 'X-Requested-With': 'essai'}
X = {'X-Requested-With': 'essai'}
MDP = 'un-long-mot-de-passe'


def _socle(tmp_path, acces=None):
    from fastapi import FastAPI
    from ksocle.admin import Appli, Socle
    d = tmp_path / 'd'
    d.mkdir(parents=True, exist_ok=True)
    socle = Socle(Appli(nom='essai', version='1.0.0', donnees=d, base=d / 'essai.sqlite', cle_passerelle='cle-test', reauth_passerelle=True,
                        acces=acces))
    app = FastAPI()
    socle.installer(app)
    return app, socle


def _compte(c, u='compte-test', role='admin'):
    r = c.post('/api/v1/access/local', json={'username': u, 'password': MDP, 'confirmation': MDP, 'role': role,
                                             'totp': False}, headers=H)
    assert r.status_code == 200, r.text


# ---------------------------------------------------------------------- fonctions d'accès (Python)
def test_fonctions_acces_ordre_obligatoires_et_inconnues():
    assert fonctions_acces(None) == FONCTIONS
    assert fonctions_acces(['jetons', 'totp']) == ('comptes', 'totp', 'jetons', 'sessions')
    assert fonctions_acces([]) == ('comptes', 'sessions')
    with pytest.raises(ValueError):
        fonctions_acces(['comptes', 'kerberos'])
    with pytest.raises(ValueError):
        fonctions_acces('totp')


def test_config_publique_toutes_les_fonctions_et_regles(tmp_path):
    from fastapi.testclient import TestClient
    app, socle = _socle(tmp_path)
    with TestClient(app) as c:
        cfg = c.get('/api/v1/access', headers=H).json()
    assert cfg['fonctions'] == list(FONCTIONS)
    r = cfg['regles']
    assert (r['inactivite'], r['duree_max'], r['mdp_min'], r['mdp_max']) == (8 * 3600, 24 * 3600, 12, 1024)
    assert (r['essais_max'], r['essais_fenetre']) == (5, 300) and r['hachage'].startswith('scrypt')
    socle.stock.fermer()


def test_fonctions_absentes_refusees(tmp_path):
    from fastapi.testclient import TestClient
    app, socle = _socle(tmp_path, acces=('comptes', 'sessions'))
    with TestClient(app) as c:
        cfg = c.get('/api/v1/access', headers=H).json()
        assert cfg['fonctions'] == ['comptes', 'sessions'] and cfg['jetons'] == []
        assert c.put('/api/v1/access/oidc', json={'actif': False}, headers=H).json()['key'] == 'acces.fonction_absente'
        assert c.put('/api/v1/access/ad', json={'actif': False}, headers=H).status_code == 404
        assert c.post('/api/v1/access/oidc/test', json={}, headers=H).status_code == 404
        assert c.post('/api/v1/access/tokens', json={'name': 'x', 'role': 'reader'}, headers=H).status_code == 404
        r = c.post('/api/v1/access/local', json={'username': 'avec-totp', 'password': MDP, 'confirmation': MDP,
                                                 'role': 'reader', 'totp': True}, headers=H)
        assert r.status_code == 404
        _compte(c, 'sans-totp', 'reader')
        assert c.post('/api/v1/access/local/sans-totp/totp/reset', json={}, headers=H).status_code == 404
        st = c.get('/api/v1/setup/status').json()
        assert 'totp' not in st['steps'] and 'access' not in st['steps'] and st['access_methods'] == []
        assert st['totp_default'] is False
    # réglage Keycloak d'avant (actif) gardé mais jamais utilisé quand la fonction est retirée
    socle.stock.poser('oidc', {'actif': True, 'emetteur': 'https://kc.exemple.lan/realms/x'})
    assert socle.acces.oidc_cfg()['actif'] is False and socle.acces.methodes()['oidc'] is False
    socle.stock.fermer()


def test_jeton_existant_refuse_si_fonction_retiree(tmp_path):
    from fastapi.testclient import TestClient
    from ksocle.admin import Appli, Socle
    app, socle = _socle(tmp_path)
    with TestClient(app) as c:
        j = c.post('/api/v1/access/tokens', json={'name': 'supervision', 'role': 'reader'}, headers=H).json()
        assert c.get('/api/v1/me', headers={'Authorization': f'Bearer {j["valeur"]}'}).status_code == 200
    socle.stock.fermer()
    d = tmp_path / 'd'
    s2 = Socle(Appli(nom='essai', version='1.0.0', donnees=d, base=d / 'essai.sqlite', acces=('comptes', 'totp')))
    assert s2.acces._par_jeton(j['valeur']) is None
    s2.stock.fermer()


def test_mon_compte_totp_propose(tmp_path):
    from fastapi.testclient import TestClient
    for acces, attendu in ((None, True), (('comptes',), False)):
        app, socle = _socle(tmp_path / str(attendu), acces=acces)
        with TestClient(app) as c:
            _compte(c)
            assert c.post('/api/v1/auth/login', json={'username': 'compte-test', 'password': MDP}, headers=X).status_code == 200
            assert c.get('/api/v1/me').json()['totp_propose'] is attendu
            if not attendu:
                assert c.post('/api/v1/me/totp/start', json={}, headers=X).status_code == 404
        socle.stock.fermer()


def test_fermer_toutes_les_sessions(tmp_path):
    from fastapi.testclient import TestClient
    app, socle = _socle(tmp_path)
    with TestClient(app) as a, TestClient(app) as b:
        _compte(a, 'premier')
        _compte(a, 'second', 'reader')
        for c, u in ((a, 'premier'), (b, 'second')):
            assert c.post('/api/v1/auth/login', json={'username': u, 'password': MDP}, headers=X).status_code == 200
            assert c.get('/api/v1/me').status_code == 200
        r = a.post('/api/v1/access/sessions/close', json={}, headers=X)           # sans confirmation : refus
        assert r.status_code == 401 and r.json()['key'] == 'auth.reauth'
        assert b.post('/api/v1/access/sessions/close', json={'confirmation': MDP}, headers=X).status_code == 403
        r = a.post('/api/v1/access/sessions/close', json={'confirmation': MDP}, headers=X)
        assert r.status_code == 200 and r.json()['generation'] == 1
        assert b.get('/api/v1/me').status_code == 401                            # l'autre session est fermée
        assert a.get('/api/v1/me').json()['utilisateur'] == 'premier'           # celle de l'appelant reste ouverte
    assert 'sessions.close_all' in [e['action'] for e in socle.audit.lister(limite=20)['entrees']]
    socle.stock.fermer()


def test_route_etape_avec_onglet():
    assert Etape('acces', 'Accès', route='#/access?onglet=totp').route == '#/access?onglet=totp'
    for mauvaise in ('#/access?onglet=<b>', '#/access?', 'javascript:alert(1)', '#/access?onglet=a"b'):
        with pytest.raises(ValueError):
            Etape('acces', 'Accès', route=mauvaise)


# ---------------------------------------------------------------------- page (socle.js sous node)
NODE = shutil.which('node')
AMORCE = """
const vm = require('vm');
const ctx = { window: {}, document: { documentElement: { dataset: {} } }, console,
  t: (k, p) => k + (p ? JSON.stringify(p) : ''), tn: k => k, nf: n => String(n),
  esc: s => String(s).replace(/[&<>"']/g, c => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c])),
  aLeRole: () => true, MOI: { role: 'admin', methode: 'local', utilisateur: 'admin' }, LANGUE: 'fr' };
ctx.window = ctx;
vm.createContext(ctx);
vm.runInContext(require('fs').readFileSync(%s, 'utf8') + `
;globalThis.R = { SOCLE_MENU, SOCLE_MENU_INFRA, socleNavAdmin, socleNavInfra, fonctionsAcces, htmlOnglets, htmlPanneau, ONGLETS_ACCES };`, ctx);
const R = ctx.R;
"""


def _node(code: str):
    js = AMORCE % json.dumps(str(WEB / 'socle.js')) + code
    r = subprocess.run([NODE, '-e', js], capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout)


@pytest.mark.skipif(not NODE, reason='node absent')
def test_js_ports_dans_infrastructure():
    v = _node("console.log(JSON.stringify([R.SOCLE_MENU.map(m => m.route), R.SOCLE_MENU_INFRA.map(m => m.route),"
              " R.socleNavAdmin(), R.socleNavAdmin({ infra: false }), R.socleNavInfra({ titre: false }),"
              " R.socleNavAdmin({ sansReglages: true })]))")
    admin, infra, nav, sans_infra, infra_seul, sans_reglages = v
    assert 'ports' not in admin and infra == ['ports']
    assert nav.index('adm.infra') < nav.index('href="#/ports"') < nav.index('adm.groupe')
    assert nav.count('href="#/ports"') == 1 and 'data-route="ports"' in nav
    assert 'ports' not in sans_infra and 'adm.infra' not in sans_infra
    assert 'href="#/ports"' in infra_seul and 'nav-group-title' not in infra_seul
    assert 'href="#/settings"' not in sans_reglages and 'href="#/ports"' in sans_reglages


@pytest.mark.skipif(not NODE, reason='node absent')
def test_js_onglets_selon_fonctions():
    v = _node("""const f = c => R.fonctionsAcces(c);
      const a = [f({}), f({ fonctions: ['comptes', 'sessions', 'jetons'] }), f({ fonctions: ['totp', 'sessions'] })];
      ctx.SOCLE = { acces: ['comptes', 'totp'] };
      a.push(f({ fonctions: ['comptes', 'totp', 'oidc', 'ad', 'jetons', 'sessions'] }));
      console.log(JSON.stringify(a));""")
    tous, sans_centralise, totp_sans_comptes, page = v
    assert tous == ['comptes', 'totp', 'oidc', 'ad', 'jetons', 'sessions']
    assert sans_centralise == ['comptes', 'jetons', 'sessions']
    assert totp_sans_comptes == ['sessions']                 # TOTP n'a de sens qu'avec des comptes locaux
    assert page == ['comptes', 'totp', 'sessions']           # SOCLE.acces restreint côté page


@pytest.mark.skipif(not NODE, reason='node absent')
def test_js_onglets_aria():
    v = _node("""const o = [{ id: 'comptes', titre: 'A' }, { id: 'totp', titre: '<B>' }];
      console.log(JSON.stringify([R.htmlOnglets('ac', o, 'totp', 'Fonctions'), R.htmlPanneau('ac', 'comptes', 'totp', 'x'),
        R.htmlPanneau('ac', 'totp', 'totp', 'y')]));""")
    liste, cache, visible = v
    assert 'role="tablist" aria-label="Fonctions"' in liste and liste.count('role="tab"') == 2
    assert 'id="ac-t-totp" aria-controls="ac-p-totp" aria-selected="true" tabindex="0"' in liste
    assert 'id="ac-t-comptes" aria-controls="ac-p-comptes" aria-selected="false" tabindex="-1"' in liste
    assert '&lt;B&gt;' in liste and '<B>' not in liste
    assert 'role="tabpanel" id="ac-p-comptes" aria-labelledby="ac-t-comptes" tabindex="0" hidden' in cache
    assert 'hidden' not in visible


def test_js_textes_fr_en_et_setup_integre():
    i18n = (WEB / 'i18n.js').read_text(encoding='utf-8')
    for cle in ('adm.infra', 'ong.liste', 'ong.comptes', 'ong.totp', 'ong.oidc', 'ong.ad', 'ong.jetons', 'ong.sessions',
                'ses.fermer', 'ses.fermer_texte', 'ong.totp_resume'):
        assert i18n.count(f'"{cle}"') == 2, cle
    js = (WEB / 'socle.js').read_text(encoding='utf-8')
    assert "segments: chemin.split('/').slice(1), integre: true" in js      # étape de l'assistant : onglet de la route
    assert "history.replaceState(null, '', location.pathname + location.search + h)" in js
    assert "'/api/v1/access/sessions/close'" in js


def test_code_a_usage_unique_non_ascii(tmp_path):
    """« ٣ » est un chiffre pour Python : refusé, jamais une erreur 500."""
    from ksocle.admin.acces import Acces
    a = Acces.__new__(Acces)
    assert Acces._totp_ok(a, "JBSWY3DPEHPK3PXP", "٣٣٣٣٣٣", "x") is False
