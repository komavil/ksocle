# SPDX-License-Identifier: AGPL-3.0-or-later
"""Menu d'aide (ksocle.aide) : adresses par défaut FR / EN, base propre, surcharges (adresse, gabarit {langue} /
{appli}, par langue), entrée masquée, refus clairs (non https, javascript:, identifiants, gabarit inconnu, entrée
inconnue, nom d'appli), paramètres d'Appli (<APPLI>_AIDE_BASE, <APPLI>_AIDE_MASQUER) et clé « aide » de
GET /api/v1/auth/methods et GET /api/v1/about (publiques)."""
from pathlib import Path

import pytest

import ksocle
from ksocle.aide import BASE_DEFAUT, ENTREES, ErreurAide, langue_de, liens_aide, liens_aide_langues, masquer

K = 'https://github.com/komavil'


def test_defauts_fr_en():
    assert BASE_DEFAUT == K and ENTREES == ('site', 'prerequis', 'documentation', 'kb')
    assert liens_aide('monappli', 'fr') == {
        'site': f'{K}/monappli', 'prerequis': f'{K}/monappli/blob/main/README.fr.md#installation',
        'documentation': f'{K}/monappli/blob/main/README.fr.md', 'kb': f'{K}/monappli/issues'}
    assert liens_aide('monappli', 'en') == {
        'site': f'{K}/monappli', 'prerequis': f'{K}/monappli/blob/main/README.md#installation',
        'documentation': f'{K}/monappli/blob/main/README.md', 'kb': f'{K}/monappli/issues'}
    assert list(liens_aide('monappli', 'fr')) == list(ENTREES)                    # ordre du menu
    assert liens_aide('monappli', 'fr-FR') == liens_aide('monappli', 'fr')
    assert liens_aide('monappli', 'de') == liens_aide('monappli', 'en') == liens_aide('monappli', None)
    assert langue_de('FR') == 'fr' and langue_de('') == 'en'
    assert set(liens_aide_langues('monappli')) == {'fr', 'en'}
    assert 'aide' in ksocle.modules('client') and 'aide' in ksocle.modules('local')


def test_base_propre():
    l = liens_aide('monappli', 'fr', base='https://docs.exemple.org/produits/')
    assert l['site'] == 'https://docs.exemple.org/produits/fr/monappli/'
    assert l['documentation'] == 'https://docs.exemple.org/produits/fr/manuels/monappli/'
    assert liens_aide('monappli', 'en', base='  ')['site'] == f'{K}/monappli'       # vide = défaut
    for b in ('http://docs.exemple.org', 'https://docs.exemple.org/?x=1', 'https://docs.exemple.org/#a', 'docs.exemple.org'):
        with pytest.raises(ErreurAide):
            liens_aide('monappli', 'fr', base=b)


def test_surcharges_gabarits_et_par_langue():
    s = {'site': 'https://www.exemple.org/{langue}/{appli}/',
         'documentation': {'fr': 'https://doc.exemple.org/fr/guide/', 'en': 'https://doc.exemple.org/en/guide/'},
         'kb': {'fr': 'https://kb.exemple.org/fr/'}}
    fr, en = liens_aide('monappli', 'fr', surcharges=s), liens_aide('monappli', 'en', surcharges=s)
    assert fr['site'] == 'https://www.exemple.org/fr/monappli/' and en['site'] == 'https://www.exemple.org/en/monappli/'
    assert fr['documentation'] == 'https://doc.exemple.org/fr/guide/' and en['documentation'] == 'https://doc.exemple.org/en/guide/'
    assert fr['kb'] == 'https://kb.exemple.org/fr/' and en['kb'] == f'{K}/monappli/issues'      # langue absente = défaut
    assert fr['prerequis'] == f'{K}/monappli/blob/main/README.fr.md#installation'


def test_entree_masquee():
    for v in (None, False, ''):
        l = liens_aide('monappli', 'fr', surcharges={'kb': v})
        assert list(l) == ['site', 'prerequis', 'documentation']
    assert 'prerequis' not in liens_aide('monappli', 'en', surcharges={'prerequis': {'en': None}})
    assert 'prerequis' in liens_aide('monappli', 'fr', surcharges={'prerequis': {'en': None}})
    assert masquer('kb, prerequis') == {'kb': None, 'prerequis': None} and masquer('') == {} and masquer(['kb']) == {'kb': None}
    assert liens_aide('monappli', 'fr', surcharges=masquer(ENTREES)) == {}


@pytest.mark.parametrize('url, cle', [
    ('http://www.exemple.org/', 'aide.https'),
    ('javascript:alert(1)', 'aide.https'),
    ('JaVaScRiPt:alert(1)', 'aide.https'),
    ('data:text/html,<b>x</b>', 'aide.url'),
    ('//www.exemple.org/', 'aide.https'),
    ('/fr/aide/', 'aide.https'),
    ('https://', 'aide.url'),
    ('https://user:mdp@www.exemple.org/', 'aide.url'),
    ('https://www.exemple.org/ a', 'aide.url'),
    ('https://www.exemple.org/"onmouseover="x', 'aide.url'),
    ('https://www.exemple.org:99999/', 'aide.url'),
    ('https://www.exemple.org/' + 'a' * 2100, 'aide.url'),
    ('https://www.exemple.org/{version}/', 'aide.gabarit'),
    ('https://www.exemple.org/{0.__class__}/', 'aide.gabarit'),
])
def test_refus(url, cle):
    with pytest.raises(ErreurAide) as e:
        liens_aide('monappli', 'fr', surcharges={'site': url})
    assert e.value.cle == cle and 'menu d\'aide' in str(e.value)


def test_refus_reglage():
    with pytest.raises(ErreurAide) as e:
        liens_aide('monappli', 'fr', surcharges={'faq': 'https://x.exemple.org/'})
    assert e.value.cle == 'aide.entree' and 'faq' in str(e.value)
    with pytest.raises(ErreurAide) as e:
        liens_aide('monappli', 'fr', surcharges={'site': {'de': 'https://x.exemple.org/'}})
    assert e.value.cle == 'aide.langue'
    with pytest.raises(ErreurAide) as e:
        liens_aide('monappli', 'fr', surcharges={'site': 42})
    assert e.value.cle == 'aide.url'
    with pytest.raises(ErreurAide):
        liens_aide('monappli', 'fr', surcharges=['site'])
    for nom in ('MonAppli', '../x', '', 'a' * 40, 'mon appli', None):
        with pytest.raises(ErreurAide) as e:
            liens_aide(nom, 'fr')
        assert e.value.cle == 'aide.appli'


# ---------------------------------------------------------------------- ksocle.admin : Appli et API publique
def test_appli_depuis_env(monkeypatch, tmp_path):
    pytest.importorskip('fastapi')
    from ksocle.admin import Appli
    monkeypatch.setenv('ESSAI_DONNEES', str(tmp_path))
    a = Appli.depuis_env('essai', '1.0.0')
    assert a.aide_base == '' and a.aide is None
    monkeypatch.setenv('ESSAI_AIDE_BASE', ' https://docs.exemple.org ')
    monkeypatch.setenv('ESSAI_AIDE_MASQUER', 'kb,prerequis')
    a = Appli.depuis_env('essai', '1.0.0')
    assert a.aide_base == 'https://docs.exemple.org' and a.aide == {'kb': None, 'prerequis': None}


def _app(donnees: Path, **aide):
    from fastapi import FastAPI
    from ksocle.admin import Appli, Socle
    donnees.mkdir(parents=True, exist_ok=True)
    socle = Socle(Appli(nom='essai', version='1.0.0', donnees=donnees, base=donnees / 'essai.sqlite', **aide))
    app = FastAPI()
    socle.installer(app)
    return app, socle


def test_cle_aide_dans_methods_et_about(tmp_path):
    pytest.importorskip('httpx')
    from fastapi.testclient import TestClient
    app, socle = _app(tmp_path / 'd')
    try:
        with TestClient(app) as c:
            m = c.get('/api/v1/auth/methods')
            assert m.status_code == 200
            assert m.json()['aide'] == {'fr': liens_aide('essai', 'fr'), 'en': liens_aide('essai', 'en')}
            a = c.get('/api/v1/about')                           # publique, sans session
            assert a.status_code == 200 and a.json()['aide'] == m.json()['aide']
            assert a.json()['aide']['en']['documentation'] == f'{K}/essai/blob/main/README.md'
    finally:
        socle.stock.fermer()


def test_cle_aide_surchargee_et_masquee(tmp_path):
    pytest.importorskip('httpx')
    from fastapi.testclient import TestClient
    app, socle = _app(tmp_path / 'd', aide_base='https://docs.exemple.org',
                      aide={'kb': None, 'site': 'https://www.exemple.org/{langue}/'})
    try:
        with TestClient(app) as c:
            r = c.get('/api/v1/auth/methods').json()['aide']
            assert list(r['fr']) == ['site', 'prerequis', 'documentation']
            assert r['fr']['site'] == 'https://www.exemple.org/fr/' and r['en']['site'] == 'https://www.exemple.org/en/'
            assert r['en']['prerequis'] == 'https://docs.exemple.org/en/essai/requirements/'
    finally:
        socle.stock.fermer()


def test_reglage_refuse_au_demarrage(tmp_path):
    pytest.importorskip('fastapi')
    with pytest.raises(ErreurAide) as e:
        _app(tmp_path / 'd', aide={'site': 'javascript:alert(1)'})
    assert e.value.cle == 'aide.https'
    with pytest.raises(ErreurAide):
        _app(tmp_path / 'e', aide_base='http://docs.exemple.org')


def test_code_enrolement_sur_une_appliance(monkeypatch, tmp_path):
    """<APPLI>_APPLIANCE=1 : l'assistant renvoie à la console de la machine, pas à « docker logs »."""
    pytest.importorskip('httpx')
    from fastapi.testclient import TestClient
    from ksocle.admin import Appli
    monkeypatch.setenv('ESSAI_DONNEES', str(tmp_path))
    assert Appli.depuis_env('essai', '1.0.0').ou_code == 'docker logs essai'
    monkeypatch.setenv('ESSAI_APPLIANCE', '1')
    assert Appli.depuis_env('essai', '1.0.0').ou_code == 'console'
    app, socle = _app(tmp_path / 'd', appliance=True)
    try:
        with TestClient(app) as c:
            assert c.get('/api/v1/auth/methods').json()['appliance'] is True
    finally:
        socle.stock.fermer()
    web = Path(__file__).resolve().parents[1] / 'ksocle/web/socle'
    assert (web / 'i18n.js').read_text(encoding='utf-8').count('"wiz.code_aide_console"') == 2
    assert "methodes.appliance ? 'wiz.code_aide_console'" in (web / 'socle.js').read_text(encoding='utf-8')
