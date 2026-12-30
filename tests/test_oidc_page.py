# SPDX-License-Identifier: AGPL-3.0-or-later
"""Interface de la connexion OIDC (2026-12-27) : textes FR / EN (mêmes clés, consignes « à déclarer » pour chaque
fournisseur préréglé du moteur), préremplissage par fournisseur et confirmation avant d'écraser (socle.js sous node),
puis au navigateur (exemple web/charte/acces-exemple.html) : écran de connexion avec le formulaire en haut puis le
bouton OIDC en dessous (formulaire → « ou » → bouton, focus sur l'identifiant), sans bouton quand l'OIDC est inactif,
noms et groupes échappés."""
import functools
import http.server
import json
import re
import shutil
import subprocess
import threading
from pathlib import Path

import pytest

import ksocle
from ksocle.admin.oidc import FOURNISSEURS

WEB = Path(ksocle.chemin_web())
SOCLE = WEB / 'socle'
NODE = shutil.which('node')


def _textes():
    """I18N.fr et I18N.en du socle, lus par node (le fichier est du JavaScript)."""
    js = ("global.document = { documentElement: { dataset: {} } }; global.I18N = { fr: {}, en: {} };"
          f"eval(require('fs').readFileSync({json.dumps(str(SOCLE / 'i18n.js'))}, 'utf8'));"
          "console.log(JSON.stringify(I18N));")
    r = subprocess.run([NODE, '-e', js], capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout)


# ---------------------------------------------------------------------- textes
@pytest.mark.skipif(not NODE, reason='node absent')
def test_textes_fr_en_memes_cles_et_fournisseurs():
    i = _textes()
    fr, en = i['fr'], i['en']
    assert len(fr) == len(en) and set(fr) == set(en)
    for p in FOURNISSEURS:                                  # consignes, aide de l'émetteur et des claims : chacun
        for prefixe in ('oidc.d_', 'oidc.e_', 'oidc.cg_'):
            assert fr.get(prefixe + p) and en.get(prefixe + p), prefixe + p
        assert 1 <= len(fr['oidc.d_' + p].split('\n')) <= 3 and len(en['oidc.d_' + p].split('\n')) == len(fr['oidc.d_' + p].split('\n'))
    assert fr['ong.oidc'] == en['ong.oidc'] == 'OIDC'
    assert fr['cnx.oidc'] == 'Se connecter avec {nom}' and en['cnx.oidc'] == 'Sign in with {nom}'
    assert fr['oidc.decouvrir'] == 'Vérifier la découverte' and fr['oidc.essayer'] == 'Tester la connexion'
    # textes génériques : plus de « Keycloak » (il reste dans les consignes et aides propres à Keycloak)
    for cle in ('ac.l_vide', 'ong.comptes_lead', 'ong.totp_externe', 'ong.oidc_lead', 'wiz.compte_lead',
                'source.oidc', 'ac.oidc_on', 'cnx.refus_keycloak', 'cnx.feat_acces', 'ac.o_activer', 'ac.o_ok_actif'):
        assert 'Keycloak' not in fr[cle] and 'Keycloak' not in en[cle], cle


def test_socle_js_sans_texte_keycloak_en_dur():
    js = (SOCLE / 'socle.js').read_text(encoding='utf-8')
    code = re.sub(r'/\*.*?\*/', '', js, flags=re.S)
    assert 'Keycloak' not in code
    assert "t('cnx.oidc', { nom: etat.oidc_nom || t('source.oidc') })" in js
    assert "'/api/v1/access/oidc/trial'" in js and "'/api/v1/setup/access/trial/result'" in js
    assert "window.open('', 'oidc-essai'" in js and 'w.opener = null' in js


# ---------------------------------------------------------------------- préremplissage (node)
AMORCE = """
const vm = require('vm');
const ctx = { window: {}, document: { documentElement: { dataset: {} } }, console,
  t: (k, p) => k + (p ? JSON.stringify(p) : ''), tn: k => k, nf: n => String(n),
  esc: s => String(s).replace(/[&<>"']/g, c => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c])),
  aLeRole: () => true, MOI: { role: 'admin', methode: 'local', utilisateur: 'admin' }, LANGUE: 'fr' };
ctx.window = ctx;
vm.createContext(ctx);
vm.runInContext(require('fs').readFileSync(%s, 'utf8') + `
;globalThis.R = { oidcPreremplir, oidcPreset, oidcNomFournisseur, htmlModele };`, ctx);
const R = ctx.R;
const P = %s;
"""


def _node(code: str):
    presets = [{'id': k, **v} for k, v in FOURNISSEURS.items()]
    js = AMORCE % (json.dumps(str(SOCLE / 'socle.js')), json.dumps(presets)) + code
    r = subprocess.run([NODE, '-e', js], capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout)


@pytest.mark.skipif(not NODE, reason='node absent')
def test_preremplissage_par_fournisseur():
    v = _node("""const p = id => R.oidcPreset(P, id);
      const vide = { emetteur: '', portees: 'openid profile email', claim_groupes: 'groups', claim_utilisateur: 'preferred_username', type_client: 'confidentiel' };
      const out = [
        R.oidcPreremplir(vide, p('autre'), p('pocketid')),                                   // rien de saisi
        R.oidcPreremplir(Object.assign({}, vide, { emetteur: 'https://{hôte}/realms/{realm}' }), p('keycloak'), p('entra')),  // modèle intact
        R.oidcPreremplir(Object.assign({}, vide, { emetteur: 'https://idp.exemple.lan/realms/x' }), p('keycloak'), p('google')),
        R.oidcPreremplir(Object.assign({}, vide, { emetteur: 'https://idp.exemple.lan', type_client: 'public' }), p('pocketid'), p('autre')),
        R.oidcPreremplir(Object.assign({}, vide, { claim_groupes: 'realm_access.roles' }), p('keycloak'), p('zitadel')),
      ];
      console.log(JSON.stringify(out));""")
    pocket, entra, google, autre, zitadel = v
    assert pocket['ecrases'] == []
    assert pocket['valeurs'] == {'emetteur': 'https://{hôte}', 'portees': 'openid profile email groups',
                                 'claim_groupes': 'groups', 'claim_utilisateur': 'preferred_username',
                                 'type_client': 'confidentiel'}
    assert entra['ecrases'] == [] and entra['valeurs']['emetteur'] == FOURNISSEURS['entra']['emetteur']
    assert entra['valeurs']['claim_groupes'] == 'groups, roles'
    assert google['ecrases'] == ['emetteur']                     # émetteur saisi : confirmation demandée
    assert google['valeurs']['claim_utilisateur'] == 'email' and google['valeurs']['claim_groupes'] == 'email, hd'
    assert 'emetteur' not in autre['valeurs'] and autre['ecrases'] == ['type_client']   # « autre » garde l'émetteur
    assert zitadel['ecrases'] == ['claim_groupes']


@pytest.mark.skipif(not NODE, reason='node absent')
def test_modele_echappe_et_nom_du_fournisseur():
    v = _node("""console.log(JSON.stringify([R.htmlModele('https://{hôte}/<b>/{realm}'), R.oidcNomFournisseur(R.oidcPreset(P, 'entra')),
      R.oidcNomFournisseur(R.oidcPreset(P, 'autre')), R.oidcNomFournisseur(null)]));""")
    modele, entra, autre, aucun = v
    assert modele == 'https://<mark class="a-remplacer">{hôte}</mark>/&lt;b&gt;/<mark class="a-remplacer">{realm}</mark>'
    assert entra == 'Microsoft Entra ID' and autre == 'oidc.autre' and aucun == 'source.oidc'


# ---------------------------------------------------------------------- au navigateur (exemple de la charte)
def _navigateur():
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        return None
    return sync_playwright


@pytest.fixture(scope='module')
def page():
    sp = _navigateur()
    if sp is None:
        pytest.skip('playwright absent')

    class Muet(http.server.SimpleHTTPRequestHandler):
        def log_message(self, *a):
            pass

    srv = http.server.ThreadingHTTPServer(('127.0.0.1', 0), functools.partial(Muet, directory=str(WEB)))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    with sp() as p:
        try:
            nav = p.chromium.launch()
        except Exception as e:                              # Chromium non installé
            srv.shutdown()
            pytest.skip(f'chromium absent : {e}')
        pg = nav.new_page()
        erreurs = []
        pg.on('pageerror', lambda e: erreurs.append(str(e)))
        yield pg, f'http://127.0.0.1:{srv.server_port}/charte/acces-exemple.html', erreurs
        nav.close()
    srv.shutdown()


def test_connexion_formulaire_puis_bouton_oidc(page):
    pg, base, erreurs = page
    pg.goto(f'{base}?lang=fr&ecran=connexion&oidc=1')
    pg.wait_for_function("document.activeElement && document.activeElement.id === 'cx-u'")
    assert pg.evaluate("""() => { const b = document.querySelector('#cx-oidc'), o = document.querySelector('#cx-carte .ou'), f = document.querySelector('#f-cnx');
      const apres = (x, y) => !!(x.compareDocumentPosition(y) & Node.DOCUMENT_POSITION_FOLLOWING); return apres(f, o) && apres(o, b); }""")
    assert pg.text_content('#cx-carte .ou').strip() == 'ou'
    assert pg.text_content('#cx-oidc').strip() == 'Se connecter avec Keycloak'
    assert pg.get_attribute('#cx-oidc', 'href').startswith('/auth/oidc?suivant=')
    pg.goto(f'{base}?lang=en&ecran=connexion&oidc=0')
    pg.wait_for_function("document.activeElement && document.activeElement.id === 'cx-u'")
    assert pg.locator('#cx-oidc').count() == 0 and pg.locator('#cx-carte .ou').count() == 0
    assert not erreurs, erreurs


def test_noms_et_groupes_echappes(page):
    pg, base, erreurs = page
    pg.goto(f'{base}?lang=fr&ecran=connexion&oidc=0')
    pg.wait_for_selector('#f-cnx')
    piege = '<img src=x onerror="window.PIEGE=1">'
    pg.evaluate("""p => {
      const h = document.createElement('div'); h.id = 'essai-cnx'; document.body.appendChild(h);
      ecranConnexion(h, { local: true, oidc: true, oidc_nom: p, hote: 'exemple-01', version: '1' }, { surConnecte: () => {} });
      const z = document.createElement('div'); z.id = 'essai-form'; document.body.appendChild(z);
      formOidc(z, { oidc: { fournisseur: 'piege', nom_affiche: p, emetteur: 'https://{x}', groupes_admin: [p], libelles: { [p]: p } },
        oidc_fournisseurs: [{ id: 'piege', nom: p, emetteur: '', portees: 'openid', claim_groupes: 'groups', claim_utilisateur: 'sub', type_client: 'confidentiel', end_session: true }] },
        { enregistrer: async () => ({}), tester: async () => ({}) });
    }""", piege)
    assert pg.locator('#essai-cnx img, #essai-form img').count() == 0
    assert pg.evaluate('window.PIEGE') is None
    assert piege in pg.text_content('#essai-cnx #cx-oidc')
    assert piege in pg.text_content('#essai-form .fourn-nom')
    assert piege in pg.text_content('#essai-form .jeton-grp')
    assert pg.input_value('#essai-form [data-c="nom_affiche"]') == piege
    assert not erreurs, erreurs


def test_onglet_oidc_preremplit_et_demande_confirmation(page):
    pg, base, erreurs = page
    pg.goto('about:blank')
    pg.goto(f'{base}?lang=fr&fournisseur=keycloak#/access?onglet=oidc')
    pg.wait_for_selector('#ac-oidc .fourn-grille')
    assert pg.locator('#ac-oidc [role="radiogroup"]').count() == 2
    pg.locator('#ac-oidc label.fourn:has(input[value="google"])').click()
    pg.wait_for_selector('.dlg')
    pg.locator('.dlg [data-r="non"]').click()
    assert pg.eval_on_selector('#ac-oidc input[name$="-fourn"]:checked', 'r => r.value') == 'keycloak'
    pg.locator('#ac-oidc label.fourn:has(input[value="google"])').click()
    pg.locator('.dlg [data-r="oui"]').click()
    assert pg.input_value('#ac-oidc [data-c="emetteur"]') == 'https://accounts.google.com'
    assert pg.input_value('#ac-oidc [data-c="claim_utilisateur"]') == 'email'
    assert pg.locator('#ac-oidc [data-ligne-postlo]').is_hidden()          # Google : pas de déconnexion
    pg.locator('#ac-oidc input[value="public"]').check()
    assert pg.locator('#ac-oidc [data-secret]').is_hidden()
    assert not erreurs, erreurs
