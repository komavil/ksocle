# SPDX-License-Identifier: AGPL-3.0-or-later
"""ksocle.assistant (progression de l'assistant de configuration, bouton « Setup ») : étapes, pastille faits/total,
reprise là où on l'a laissé, étapes écartées, vérification automatique, fin et relance ; API /api/v1/setup/progress de
ksocle.admin ; setup.js sous node (bouton, frise, textes FR/EN) et setup.css (halo coupé par prefers-reduced-motion)."""
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

import ksocle
from ksocle.assistant import COMMUNES, Assistant, ErreurAssistant, Etape, FichierEtat, MemoireEtat

WEB = Path(ksocle.chemin_web()) / 'socle'


def _sept(stock=None, **verif):
    return Assistant(Assistant.communes('reseau', 'heure', 'dns', 'acces', 'sauvegarde', 'syslog', 'maj',
                                        routes={'reseau': '#/network'}, verifier=verif), stock or MemoireEtat())


def test_etat_initial():
    e = _sept().etat('fr')
    assert (e['total'], e['faits'], e['courant'], e['termine'], e['pulse']) == (7, 0, 'reseau', False, True)
    assert [x['id'] for x in e['etapes']] == ['reseau', 'heure', 'dns', 'acces', 'sauvegarde', 'syslog', 'maj']
    assert e['etapes'][0]['titre'] == 'Réseau' and e['etapes'][0]['route'] == '#/network'
    assert _sept().etat('en')['etapes'][1]['titre'] == 'Time and NTP'
    assert _sept().etat()['etapes'][0]['titre'] == {'fr': 'Réseau', 'en': 'Network'}


def test_pastille_trois_sur_sept_et_reprise(tmp_path):
    f = FichierEtat(tmp_path / 'a' / 'assistant.json')
    a = _sept(f)
    for i in ('reseau', 'heure', 'dns'):
        e = a.marquer(i, 'fait')
    assert (e['faits'], e['total'], e['courant']) == (3, 7, 'acces')
    a.aller('sauvegarde')
    # nouvelle instance (redémarrage de l'appli) : même progression, reprise sur l'étape laissée
    e = _sept(FichierEtat(tmp_path / 'a' / 'assistant.json')).etat()
    assert (e['faits'], e['courant']) == (3, 'sauvegarde')
    assert (tmp_path / 'a' / 'assistant.json').stat().st_mode & 0o777 == 0o600
    assert json.loads((tmp_path / 'a' / 'assistant.json').read_text())['format'] == 1


def test_etape_suivante_non_faite_et_retour_au_debut():
    a = _sept()
    a.marquer('heure', 'fait')
    assert a.marquer('maj', 'fait')['courant'] == 'reseau'          # après la dernière : la première non faite
    assert a.marquer('reseau', 'fait')['courant'] == 'dns'          # « heure » déjà faite : sautée


def test_facultative_ecartee_compte_comme_faite():
    a = _sept()
    e = a.marquer('syslog', 'ecarte')
    assert e['faits'] == 1 and next(x for x in e['etapes'] if x['id'] == 'syslog')['statut'] == 'ecarte'
    with pytest.raises(ErreurAssistant) as x:
        a.marquer('reseau', 'ecarte')                               # obligatoire
    assert x.value.cle == 'assistant.obligatoire'


def test_verification_automatique():
    etat = {'sauv': False}
    a = _sept(sauvegarde=lambda: etat['sauv'], dns=lambda: 1 / 0)    # erreur de vérification : à faire
    assert a.etat()['faits'] == 0
    etat['sauv'] = True
    e = a.etat()
    s = next(x for x in e['etapes'] if x['id'] == 'sauvegarde')
    assert e['faits'] == 1 and s['auto'] and s['fait'] and s['statut'] == 'fait'


def test_fin_bouton_cache_puis_relance_et_a_refaire():
    a = Assistant(Assistant.communes('acces', 'maj'), MemoireEtat(), horloge=lambda: 1000.0)
    a.marquer('acces', 'fait')
    e = a.marquer('maj', 'fait')
    assert e['termine'] and not e['pulse'] and e['courant'] is None and e['termine_le'] == 1000.0
    # relance depuis le menu : l'étape ouverte change, l'assistant reste terminé
    r = a.aller('acces')
    assert r['termine'] and r['ouverte'] == 'acces'
    # « À refaire » : de nouveau à faire, le bouton revient
    e = a.marquer('acces', None)
    assert not e['termine'] and e['pulse'] and e['courant'] == 'acces' and e['termine_le'] is None and e['faits'] == 1


def test_refus():
    a = _sept()
    for corps, cle in (({'etape': 'inconnue', 'statut': 'fait'}, 'assistant.etape_inconnue'),
                       ({'etape': 'dns', 'statut': 'oui'}, 'assistant.statut'),
                       ({'rien': 1}, 'assistant.corps'), ({'aller': 'x'}, 'assistant.etape_inconnue')):
        with pytest.raises(ErreurAssistant) as x:
            a.appliquer(corps)
        assert x.value.cle == cle
    with pytest.raises(ErreurAssistant):
        a.appliquer(['pas', 'un', 'objet'])
    for mauvais in (lambda: Etape('A b', 'x'), lambda: Etape('ok', {'fr': 'x'}), lambda: Etape('ok', 'x', route='http://x'),
                    lambda: Assistant([], MemoireEtat()), lambda: Assistant([Etape('aa', 'x'), Etape('aa', 'y')], MemoireEtat()),
                    lambda: Assistant.communes('pas-commune')):
        with pytest.raises(ValueError):
            mauvais()


def test_etat_stocke_corrompu_ignore(tmp_path):
    p = tmp_path / 'assistant.json'
    p.write_text('{"statuts": {"dns": "fait", "inconnue": "fait", "heure": "piraté"}, "courant": "zz"}')
    e = _sept(FichierEtat(p)).etat()
    assert e['faits'] == 1 and e['courant'] == 'reseau'
    p.write_text('pas du json')
    assert _sept(FichierEtat(p)).etat()['faits'] == 0


def test_catalogue_commun_fr_en():
    assert {'reseau', 'heure', 'dns', 'acces', 'sauvegarde', 'syslog', 'maj'} <= set(COMMUNES)
    for v in COMMUNES.values():
        assert v['titre']['fr'] and v['titre']['en'] and v['aide']['fr'] and v['aide']['en']
    assert 'assistant' in ksocle.modules('client') and 'assistant' in ksocle.modules('local')


# ---------------------------------------------------------------------- API de ksocle.admin
def test_api_admin(tmp_path):
    pytest.importorskip('fastapi')
    pytest.importorskip('httpx')
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from ksocle.admin import Appli, Socle
    d = tmp_path / 'd'
    d.mkdir()
    socle = Socle(Appli(nom='essai', version='1.0.0', donnees=d, base=d / 'essai.sqlite', cle_passerelle='cle-test'))
    app = FastAPI()
    socle.installer(app)
    H = {'X-Essai-Cle': 'cle-test', 'X-Requested-With': 'essai', 'X-Langue': 'fr'}
    try:
        with TestClient(app) as c:
            assert c.get('/api/v1/setup/progress').status_code == 401              # jamais public
            e = c.get('/api/v1/setup/progress', headers=H).json()
            assert [x['id'] for x in e['etapes']] == ['acces', 'oidc', 'sauvegarde', 'alertes', 'maj']
            assert e['etapes'][0]['route'] == '#/access' and e['etapes'][0]['titre'] == 'Accès et TOTP'
            # étape « Connexion OIDC » : onglet OIDC de la page Accès & sécurité, facultative
            assert (e['etapes'][1]['route'], e['etapes'][1]['facultative']) == ('#/access?onglet=oidc', True)
            r = c.put('/api/v1/setup/progress', json={'etape': 'acces', 'statut': 'fait'}, headers=H).json()
            assert (r['faits'], r['total'], r['courant']) == (1, 5, 'oidc')
            r = c.put('/api/v1/setup/progress', json={'etape': 'oidc', 'statut': 'ecarte'}, headers=H).json()
            assert r['courant'] == 'sauvegarde'
            r = c.put('/api/v1/setup/progress', json={'aller': 'maj'}, headers=H).json()
            assert r['courant'] == 'maj'
            x = c.put('/api/v1/setup/progress', json={'etape': 'nope', 'statut': 'fait'}, headers=H)
            assert x.status_code == 404 and x.json()['key'] == 'assistant.etape_inconnue'
            x = c.put('/api/v1/setup/progress', json={'etape': 'maj', 'statut': 'ecarte'}, headers=H)
            assert x.status_code == 400 and x.json()['key'] == 'assistant.obligatoire'
            x = c.put('/api/v1/setup/progress', json={'etape': 'acces', 'statut': 'fait'},
                      headers={k: v for k, v in H.items() if k != 'X-Requested-With'})
            assert x.status_code == 403                                             # CSRF
        assert any(r['action'] == 'setup.progress' for r in socle.stock.lire('SELECT action FROM socle_audit'))
        assert socle.acces and socle.role_requis('GET', '/api/v1/setup/progress') == 'admin'
        # étapes de l'appli : progression gardée pour les mêmes id
        socle.etapes_assistant(Assistant.communes('reseau', 'acces'))
        e = socle.assistant.etat()
        assert (e['total'], e['faits'], e['courant']) == (2, 1, 'reseau')
    finally:
        socle.stock.fermer()


# ---------------------------------------------------------------------- interface (setup.js, setup.css, socle.js)
NODE = shutil.which('node')


def _node(code: str):
    r = subprocess.run([NODE, '-e', f"const K = require({json.dumps(str(WEB / 'setup.js'))}); {code}"],
                       capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout)


@pytest.mark.skipif(not NODE, reason='node absent')
def test_js_bouton_pastille_et_aria():
    v = _node("console.log(JSON.stringify([K.etatBouton({total: 7, faits: 3, termine: false}, 'fr'),"
              " K.etatBouton({total: 7, faits: 7, termine: true}, 'en'), K.etatBouton(null, 'en')]))")
    assert v[0] == {'cache': False, 'pulse': True, 'pastille': '3/7', 'texte': 'Setup',
                    'aria': "Assistant de configuration : 3 étapes faites sur 7. Ouvrir l'assistant."}
    assert v[1]['cache'] is True and v[1]['pulse'] is False and v[1]['aria'].startswith('Setup wizard: 7 of 7')
    assert v[2]['cache'] is True
    une = _node("console.log(JSON.stringify([K.etatBouton({total: 5, faits: 1}, 'fr').aria, K.etatBouton({total: 5, faits: 2}, 'fr').aria]))")
    assert ': 1 étape faite sur 5.' in une[0] and ': 2 étapes faites sur 5.' in une[1]


@pytest.mark.skipif(not NODE, reason='node absent')
def test_js_frise_et_textes():
    v = _node("console.log(JSON.stringify([K.htmlFrise([{titre: 'A', fait: true}, {titre: '<B>'}, {titre: 'C'}], 1, {cliquable: true, lg: 'fr'}),"
              " K.htmlFrise([{titre: 'A'}, {titre: 'B'}], 1), Object.keys(K.TXT.fr).sort(), Object.keys(K.TXT.en).sort(),"
              " K.htmlEntreeMenu('#/setup', {langue: 'en'})]))")
    cliquable, simple, fr, en, menu = v
    assert cliquable.count('<button type="button" class="wiz-etape-btn"') == 3
    assert 'aria-current="step"' in cliquable and '&lt;B&gt;' in cliquable and '<B>' not in cliquable
    assert 'wiz-etape fait' in cliquable and 'Étape 2 sur 3' in cliquable
    # frise de l'assistant de premier démarrage : même rendu qu'avant (li sans bouton, étapes passées cochées)
    assert '<li class="wiz-etape fait">' in simple and '<li class="wiz-etape cur" aria-current="step">' in simple
    assert fr == en and all(K for K in fr)
    assert 'href="#/setup"' in menu and 'Setup wizard' in menu


def test_css_halo_doux_et_mouvement_reduit():
    css = (WEB / 'setup.css').read_text(encoding='utf-8')
    m = re.search(r'\.tb-setup\.pulse \{ animation: ks-setup-halo ([\d.]+)s ease-in-out infinite; \}', css)
    assert m and 1.5 <= float(m.group(1)) <= 3.5                     # respiration lente, pas un clignotement
    red = css[css.index('@media (prefers-reduced-motion: reduce)'):]
    assert 'animation: none' in red.split('}')[0]
    assert ':focus-visible' in css
    tailles = [float(x) for x in re.findall(r'font-size: ([\d.]+)px', css)]
    assert tailles and min(tailles) >= 12


def test_socle_js_branche_le_bouton():
    js = (WEB / 'socle.js').read_text(encoding='utf-8')
    assert "KSetup.htmlFrise(" in js                                  # un seul cadre d'assistant
    assert "route: 'setup'" in js and "setup: { fn: (a, c) => ecranSetup(a, c)" in js
    assert "'/api/v1/setup/progress'" in js and 'chargerSetup();' in js
    i18n = (WEB / 'i18n.js').read_text(encoding='utf-8')
    assert i18n.count('"adm.setup"') == 2
