# SPDX-License-Identifier: AGPL-3.0-or-later
"""Page Sécurité par l'API d'une appli minimale, sans réseau : accord désactivé par défaut (aucun accès réseau),
import hors ligne (base Debian, export OSV), contrôle, VEX de l'appli, alerte sur nouvelle CVE critique/haute
(problème, audit, syslog), rôles, validation des réglages, durcissement fourni / non fourni, journal d'accès
d'uvicorn sans `code` ni `state` OIDC."""
import gzip
import json
import socket
import time
import zipfile

import pytest

from ksocle import cve

pytest.importorskip('fastapi')
pytest.importorskip('httpx')

from test_cve import BASE, CRIT, FICHE, RUST, FauxClient, bom  # noqa: E402

TRIER = cve.trier

H = {'X-Essai-Cle': 'cle-test', 'X-Requested-With': 'essai'}


def _demarrer(donnees, **k):
    from fastapi import FastAPI
    from ksocle.admin import Appli, Socle
    donnees.mkdir(parents=True, exist_ok=True)
    socle = Socle(Appli(nom='essai', version='1.2.0', donnees=donnees, base=donnees / 'essai.sqlite',
                        cle_passerelle='cle-test', **k))
    se = socle.securite
    se.dpkg = False
    se.python = False
    se.release = 'trixie'
    app = FastAPI()
    socle.installer(app)
    return app, socle


def _attendre(c, n=200):
    for _ in range(n):
        r = c.get('/api/v1/security', headers=H).json()
        if not r['en_cours'] and r['resultat']:
            return r
        time.sleep(0.02)
    raise AssertionError('contrôle jamais terminé')


@pytest.fixture(autouse=True)
def _dns(monkeypatch):
    """Aucune résolution réelle : tout nom se résout en une adresse de documentation (RFC 5737)."""
    monkeypatch.setattr(socket, 'getaddrinfo',
                        lambda h, p, *a, **k: [(socket.AF_INET, socket.SOCK_STREAM, 6, '', ('192.0.2.10', p or 443))])


@pytest.fixture
def appli(tmp_path):
    sbom = tmp_path / 'sbom.cdx.json'
    sbom.write_text(json.dumps(bom()))
    vex = tmp_path / 'vex.json'
    vex.write_text(json.dumps({"@context": "https://openvex.dev/ns/v0.2.0", "@id": "x", "author": "exemple",
                               "timestamp": "2026-12-27T00:00:00Z", "statements": [
                                   {"vulnerability": {"name": "CVE-2024-22195"}, "products": [{"@id": "pkg:pypi/jinja2"}],
                                    "status": "not_affected", "justification": "vulnerable_code_not_in_execute_path",
                                    "impact_statement": "Filtre xmlattr jamais utilisé."}]}))
    app, socle = _demarrer(tmp_path / 'd', sbom=str(sbom), vex=str(vex))
    yield app, socle, tmp_path
    socle.stock.fermer()


def _reseau_interdit(monkeypatch):
    def refus(*a, **k):
        raise AssertionError('accès réseau interdit')
    monkeypatch.setattr(socket, 'create_connection', refus)
    monkeypatch.setattr(cve.Client, 'json', refus)
    monkeypatch.setattr(cve.Client, 'telecharger', refus)


def test_par_defaut_aucun_acces_reseau(appli, monkeypatch):
    from fastapi.testclient import TestClient
    app, socle, _ = appli
    _reseau_interdit(monkeypatch)
    with TestClient(app) as c:
        r = c.get('/api/v1/security', headers=H).json()
        assert r['reglages']['actif'] is False and r['resultat'] is None
        assert r['defauts'] == {'debian_url': cve.DEBIAN_URL, 'osv_url': cve.OSV_URL}
        assert c.post('/api/v1/security/check', json={}, headers=H).status_code == 202
        r = _attendre(c)
        cles = {e['cle'] for e in r['resultat']['erreurs']}
        assert cles == {'securite.base_absente'}            # bases absentes, rien téléchargé
        assert all(e['detail'] for e in r['resultat']['erreurs'])
        assert r['resultat']['inventaire'] == {'debian': 2, 'python': 2, 'autres': 3, 'total': 7}


def test_import_hors_ligne_vex_et_alerte(appli, monkeypatch):
    from fastapi.testclient import TestClient
    app, socle, tmp = appli
    _reseau_interdit(monkeypatch)
    trames = []

    import types
    from ksocle.admin import securite

    class FauxSocket:
        def __init__(self, *a):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def sendto(self, b, adr):
            trames.append(b)
    monkeypatch.setattr(securite, 'socket', types.SimpleNamespace(
        socket=FauxSocket, SOCK_DGRAM=socket.SOCK_DGRAM, gethostname=lambda: 'essai-01a',
        getaddrinfo=lambda *a, **k: [(socket.AF_INET, 0, 0, '', ('192.0.2.1', 514))]))
    with TestClient(app) as c:
        assert c.put('/api/v1/security/settings', json={'syslog': {'actif': True, 'serveur': 'syslog.exemple.lan',
                                                                     'port': 514}}, headers=H).status_code == 200
        z = tmp / 'all.zip'
        with zipfile.ZipFile(z, 'w') as f:
            for x in (FICHE, CRIT):
                f.writestr(f"{x['id']}.json", json.dumps(x))
        r = c.post('/api/v1/security/import', content=z.read_bytes(),
                   headers={**H, 'Content-Type': 'application/octet-stream', 'X-Nom-Fichier': 'all.zip'})
        assert r.status_code == 200, r.text
        assert r.json()['type'] == 'osv' and r.json()['ajoutees'] == 2
        # crates.io (time) n'est couvert par aucun export : signalé, jamais un faux « rien à signaler »
        r = _attendre(c)
        assert {'source': 'osv', 'cle': 'securite.non_couvert', 'params': {'n': 1, 'eco': 'crates.io'}} in [
            {k: e[k] for k in ('source', 'cle', 'params')} for e in r['resultat']['erreurs']]
        z2 = tmp / 'crates.zip'
        with zipfile.ZipFile(z2, 'w') as f:
            f.writestr(f"{RUST['id']}.json", json.dumps(RUST))
        r = c.post('/api/v1/security/import', content=z2.read_bytes(),
                   headers={**H, 'Content-Type': 'application/octet-stream', 'X-Nom-Fichier': 'crates.zip'})
        assert r.json()['ecosystemes'] == ['PyPI', 'crates.io', 'npm']
        _attendre(c)
        deb = gzip.compress(json.dumps(BASE).encode())
        r = c.post('/api/v1/security/import', content=deb,
                   headers={**H, 'Content-Type': 'application/octet-stream', 'X-Nom-Fichier': 'json.gz'})
        assert r.status_code == 200 and r.json()['type'] == 'debian', r.text
        time.sleep(0.05)
        r = _attendre(c)
        res = r['resultat']
        assert res['erreurs'] == []
        d = {x['id']: x for x in res['constats']}
        assert set(d) == {'CVE-2026-0001', 'CVE-2026-0004', 'TEMP-0000000-ABCDEF', 'CVE-2024-22195', 'CVE-2026-9999',
                          'CVE-2020-26235'}
        assert d['CVE-2024-22195']['statut'] == 'non_concerne'          # VEX livré par l'appli
        assert d['CVE-2024-22195']['vex']['justification'] == 'vulnerable_code_not_in_execute_path'
        assert res['constats'][0]['id'] == 'CVE-2026-9999'              # critique en tête
        assert res['resume']['critique'] == 1 and res['resume']['haute'] == 1 and res['resume']['non_concerne'] == 1
        assert r['bases']['debian']['mode'] == 'importee' and r['bases']['osv']['mode'] == 'importee'
        # alerte : problème (page Alertes), audit, syslog
        socle.alertes.tour()
        p = socle.alertes.problemes()
        assert len(p) == 1 and p[0]['code'] == 'securite.cve' and p[0]['niveau'] == 'crit'
        # le problème nomme les nouvelles du dernier contrôle (base Debian importée après l'export OSV)
        assert p[0]['params']['n'] == 2 and 'CVE-2026-0001' in p[0]['titre_fr'] and 'CVE-2026-0001' in p[0]['titre_en']
        nouv = [e for e in socle.audit.lister()['entrees'] if e['action'] == 'security.new_cve']
        assert len(nouv) == 2 and 'CVE-2026-9999' in json.dumps(nouv)
        assert len(trames) == 2 and b'CVE-2026-9999' in trames[0] and trames[-1].startswith(b'<12>1 ')
        # nouveau contrôle sans nouveauté : même problème (pas de second e-mail), pas de nouvelle trame
        n = len(trames)
        socle.securite.controler('essai')
        socle.alertes.tour()
        assert [x['cle'] for x in socle.alertes.problemes()] == [p[0]['cle']] and len(trames) == n
        # oublier les bases : plus aucun constat au contrôle suivant
        assert c.delete('/api/v1/security/import/osv', headers=H).status_code == 200
        assert c.delete('/api/v1/security/import/debian', headers=H).status_code == 200
        assert c.delete('/api/v1/security/import/autre', headers=H).status_code == 404
        socle.securite.controler('essai')
        socle.alertes.tour()
        assert socle.alertes.problemes() == []
    assert socle.audit.verifier()['ok'] is True


def test_accord_et_en_ligne_simule(appli, monkeypatch):
    from fastapi.testclient import TestClient
    app, socle, _ = appli
    faux = FauxClient([FICHE, CRIT])
    deb = gzip.compress(json.dumps(BASE).encode())

    def telecharger(url, dest):
        assert url == 'https://miroir.exemple.lan/json'
        dest.write_bytes(deb)
        return {'date': 'Sun, 27 Dec 2026 21:50:13 GMT'}
    socle.securite.client = faux
    faux.telecharger = telecharger
    with TestClient(app) as c:
        r = c.put('/api/v1/security/settings', json={'actif': True, 'debian_url': 'https://miroir.exemple.lan/json',
                                                     'osv_url': ''}, headers={**H, 'Remote-User': 'adm-exemple'})
        g = r.json()['reglages']
        assert g['actif'] is True and g['consenti_par'] == 'adm-exemple' and g['consenti_le']
        assert g['osv_url'] == cve.OSV_URL
        res = socle.securite.controler('essai')
        assert res['en_ligne'] is True and res['erreurs'] == []
        assert {x['id'] for x in res['constats']} >= {'CVE-2026-0001', 'CVE-2026-9999'}
        envoye = json.dumps(faux.envois)
        # seuls écosystème, nom et version partent (paquets Debian : nom source, pour le score CVSS)
        for corps in faux.envois:
            for q in corps['queries']:
                assert set(q) <= {'package', 'version', 'page_token'} and set(q['package']) == {'ecosystem', 'name'}
        assert 'libssl' not in envoye and 'amd64' not in envoye and socket.gethostname() not in envoye
        m = c.get('/api/v1/security', headers=H).json()['bases']
        assert m['debian']['mode'] == 'en_ligne' and m['debian']['publiee'].startswith('Sun')
        assert any(e['action'] == 'security.consent' for e in socle.audit.lister()['entrees'])
        # retrait de l'accord : plus de nom ni de date
        g = c.put('/api/v1/security/settings', json={'actif': False}, headers=H).json()['reglages']
        assert (g['actif'], g['consenti_par'], g['consenti_le']) == (False, None, None)


def test_echec_reseau_garde_la_base(appli):
    app, socle, _ = appli
    socle.securite.poser({'actif': True})
    (socle.securite._f('debian.json.gz')).write_bytes(gzip.compress(json.dumps(BASE).encode()))

    class Panne:
        def telecharger(self, url, dest):
            raise cve.ErreurCve('securite.injoignable', url=url, e='timeout')

        def json(self, *a, **k):
            raise cve.ErreurCve('securite.injoignable', url='osv', e='timeout')
    socle.securite.client = Panne()
    res = socle.securite.controler('essai')
    assert {e['source'] for e in res['erreurs']} == {'debian', 'osv'}
    assert any(x['id'] == 'CVE-2026-0001' for x in res['constats'])     # base déjà là : comparaison faite


@pytest.mark.parametrize('corps', [{'actif': 'oui'}, {'debian_url': 'ftp://x'}, {'osv_url': 'https://u:p@h'},
                                   {'debian_url': 'http://miroir.lan/json'}, {'osv_url': 'https://127.0.0.1:9120'},
                                   {'debian_url': 'https://miroir.lan/json?token=x'},
                                   {'syslog': {'port': 70000}}, {'syslog': {'actif': True, 'serveur': ''}},
                                   {'syslog': {'serveur': 'a b'}}, {'syslog': 'x'}])
def test_reglages_refuses(appli, corps):
    from fastapi.testclient import TestClient
    app, socle, _ = appli
    with TestClient(app) as c:
        r = c.put('/api/v1/security/settings', json=corps, headers=H)
        assert r.status_code == 422 and r.json()['key'], r.text
        assert c.get('/api/v1/security', headers=H).json()['reglages']['actif'] is False


def test_import_refuse(appli):
    from fastapi.testclient import TestClient
    app, socle, _ = appli
    with TestClient(app) as c:
        hd = {**H, 'Content-Type': 'application/octet-stream'}
        for contenu in (b'', b'\x00binaire', b'{"pas": "debian"}', b'[1, 2]'):
            r = c.post('/api/v1/security/import', content=contenu, headers=hd)
            assert r.status_code in (422,), (contenu, r.text)
        assert list((socle.securite.dossier / 'recus').glob('*')) == []      # rien ne reste sur le disque
        r = c.post('/api/v1/security/import', content=b'x', headers={**hd, 'Content-Length': str(10 << 30)})
        assert r.status_code == 413


def test_roles(appli):
    from fastapi.testclient import TestClient
    app, socle, _ = appli
    socle.appli.reauth_passerelle = True                # jetons créés par la passerelle
    with TestClient(app) as c:
        jetons = {}
        for role in ('reader', 'operator'):
            r = c.post('/api/v1/access/tokens', json={'name': f'j-{role}', 'role': role, 'days': 1}, headers=H)
            jetons[role] = {'Authorization': 'Bearer ' + r.json()['valeur']}
        assert c.get('/api/v1/security', headers=jetons['reader']).status_code == 403
        assert c.get('/api/v1/security', headers=jetons['operator']).status_code == 200
        assert c.post('/api/v1/security/check', json={}, headers=jetons['operator']).status_code == 202
        assert c.put('/api/v1/security/settings', json={'actif': True}, headers=jetons['operator']).status_code == 403
        assert c.post('/api/v1/security/import', content=b'{}', headers=jetons['operator']).status_code == 403
        assert c.delete('/api/v1/security/import/osv', headers=jetons['operator']).status_code == 403
        assert c.get('/api/v1/security').status_code == 401
        # écriture par cookie sans en-tête X-Requested-With : CSRF refusé
        assert c.put('/api/v1/security/settings', json={}, headers={'X-Essai-Cle': 'cle-test'}).status_code == 403
        time.sleep(0.05)


def test_durcissement_fourni_et_non_fourni(appli, tmp_path):
    from ksocle.admin import securite
    app, socle, _ = appli
    d = {x['id']: x for x in socle.securite.etat_durcissement(True)}
    assert list(d)[:5] == list(securite.DURCISSEMENT)
    assert d['immuable'] == {'id': 'immuable', 'etat': 'non_fourni', 'source': None}
    assert d['tls']['etat'] == 'ok' and d['tls']['source'] == 'socle'
    socle.securite.durcissement = lambda: [
        {'id': 'immuable', 'etat': 'ok', 'detail_fr': 'Image vérifiée', 'detail_en': 'Image verified'},
        {'id': 'verity', 'etat': 'inventé'},
        {'id': 'pare-feu', 'etat': 'attention', 'titre_fr': 'Pare-feu', 'titre_en': 'Firewall', 'detail_fr': '<b>x</b>'},
        'pas un dict']
    d = {x['id']: x for x in socle.securite.etat_durcissement(False)}
    assert d['immuable']['etat'] == 'ok' and d['immuable']['source'] == 'appli'
    assert d['verity']['etat'] == 'non_fourni'                            # état hors liste
    assert d['pare-feu']['titre_en'] == 'Firewall' and d['tls']['etat'] == 'ko'

    def casse():
        raise RuntimeError('crochet')
    socle.securite.durcissement = casse
    assert {x['id'] for x in socle.securite.etat_durcissement(None)} >= {'immuable', 'ports'}


def test_ligne_socle_contrat():
    """Ligne « Socle » : à jour, en retard (de N versions si l'appli sait compter), inconnu, absente."""
    from ksocle.admin.securite import ETATS_SOCLE, etat_socle
    assert etat_socle(None) is None and etat_socle({}) is None and etat_socle('0.0.1') is None
    assert etat_socle({'version': None, 'publiee': '0.0.2'}) is None
    assert etat_socle({'version': '<b>1</b>', 'publiee': '0.0.2'}) is None         # version illisible : pas de ligne
    e = etat_socle({'version': '0.0.2', 'publiee': '0.0.2', 'verifie': 1798400000})
    assert e == {'version': '0.0.2', 'publiee': '0.0.2', 'verifie': 1798400000.0, 'datee': None, 'etat': 'a_jour', 'retard': None}
    assert etat_socle({'version': '0.0.3', 'publiee': '0.0.2'})['etat'] == 'a_jour'  # image d'essai plus récente
    assert etat_socle({'version': '0.0.10', 'publiee': '0.0.9'})['etat'] == 'a_jour'  # nombres, pas texte
    e = etat_socle({'version': '0.0.1', 'publiee': '0.0.2', 'verifie': None})
    assert e['etat'] == 'en_retard' and e['retard'] is None and e['verifie'] is None
    e = etat_socle({'version': '0.0.1', 'publiee': '0.0.4', 'publiees': ['0.0.1', '0.0.2', '0.0.3', '0.0.4', 'x y', 7]})
    assert e['etat'] == 'en_retard' and e['retard'] == 3
    assert etat_socle({'version': '0.0.1', 'publiee': '0.0.4', 'publiees': []})['retard'] == 1
    assert etat_socle({'version': '0.0.1', 'publiee': '0.0.4', 'retard': 2})['retard'] == 2
    assert etat_socle({'version': '0.0.1', 'publiee': '0.0.4', 'retard': -1})['retard'] is None
    for publiee in (None, '', 'pas une version !', 12):
        e = etat_socle({'version': '0.0.1', 'publiee': publiee, 'verifie': 'hier'})
        assert e == {'version': '0.0.1', 'publiee': None, 'verifie': None, 'datee': None, 'etat': 'inconnu', 'retard': None}
    assert all(etat_socle({'version': '1', 'publiee': p})['etat'] in ETATS_SOCLE for p in (None, '1', '2'))


def test_ligne_socle_publication_ancienne():
    """« À jour » d'après une publication de plus de 90 jours (miroir figé) : à vérifier (revue A-4)."""
    import time

    from ksocle.admin.securite import etat_socle
    j, t = 86400, time.time()
    for age, attendu in ((0, 'a_jour'), (89 * j, 'a_jour'), (91 * j, 'ancienne'), (-2 * j, 'ancienne')):
        e = etat_socle({'version': '0.0.2', 'publiee': '0.0.2', 'verifie': t, 'datee': t - age})
        assert e['etat'] == attendu and e['datee'] == t - age, age
    assert etat_socle({'version': '0.0.1', 'publiee': '0.0.2', 'datee': t - 400 * j})['etat'] == 'en_retard'
    for illisible in (None, 'hier', True, -1):                         # appli qui ne la donne pas : comme avant
        assert etat_socle({'version': '0.0.2', 'publiee': '0.0.2', 'datee': illisible})['etat'] == 'a_jour'


def test_ligne_socle_dans_la_page(appli):
    """Absente par défaut (image Docker) ; dictionnaire ou fonction fournis par l'appli ; crochet en panne = absente."""
    from fastapi.testclient import TestClient
    app, socle, _ = appli
    with TestClient(app) as c:
        assert c.get('/api/v1/security', headers=H).json()['socle'] is None
        socle.securite.socle = {'version': '0.0.1', 'publiee': '0.0.2', 'verifie': 1798400000}
        r = c.get('/api/v1/security', headers=H).json()
        assert r['socle'] == {'version': '0.0.1', 'publiee': '0.0.2', 'verifie': 1798400000.0, 'datee': None, 'etat': 'en_retard',
                              'retard': None}
        socle.securite.socle = lambda: {'version': '0.0.2', 'publiee': '0.0.2', 'verifie': None}
        assert c.get('/api/v1/security', headers=H).json()['socle']['etat'] == 'a_jour'
        socle.securite.socle = lambda: None
        assert c.get('/api/v1/security', headers=H).json()['socle'] is None

        def casse():
            raise RuntimeError('socle etat')
        socle.securite.socle = casse
        r = c.get('/api/v1/security', headers=H)
        assert r.status_code == 200 and r.json()['socle'] is None


def test_ports_et_secureboot(tmp_path):
    from ksocle.admin import securite
    net = tmp_path / 'proc/net'
    net.mkdir(parents=True)
    tete = '  sl  local_address rem_address   st\n'
    (net / 'tcp').write_text(tete + '0: 00000000:01BB 00000000:0000 0A\n1: 0100007F:1F90 00000000:0000 0A\n'
                             '2: 00000000:0016 0A0A0A0A:D431 01\n')
    (net / 'udp').write_text(tete + '0: 00000000:0202 00000000:0000 07\n')
    efi = tmp_path / 'sys/firmware/efi/efivars'
    efi.mkdir(parents=True)
    (efi / 'SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c').write_bytes(b'\x06\x00\x00\x00\x01')
    (tmp_path / 'proc/cmdline').write_text('BOOT_IMAGE=/vmlinuz usrhash=abc ro')
    d = securite.durcissement_detecte(True, tmp_path)
    assert d['secureboot']['etat'] == 'ok' and d['verity']['etat'] == 'ok'
    assert d['ports']['ports'] == [{'proto': 'tcp', 'port': 443, 'portee': 'toutes'},
                                   {'proto': 'tcp', 'port': 8080, 'portee': 'local'},
                                   {'proto': 'udp', 'port': 514, 'portee': 'toutes'}]
    assert d['ports']['n'] == 2


def test_config_export_sans_accord(appli):
    app, socle, _ = appli
    socle.securite.poser({'actif': True, 'osv_url': 'https://osv.exemple.lan'})
    v = socle.config.instantane()['security']
    assert v == {'debian_url': cve.DEBIAN_URL, 'osv_url': 'https://osv.exemple.lan',
                 'syslog': {'actif': False, 'serveur': '', 'port': 514}}


# ---------------------------------------------------------------------- journal d'accès (OIDC)
def test_journal_acces_sans_code_ni_state(appli):
    """La ligne d'uvicorn pour /auth/callback ne contient plus le code OIDC ni le state ; le reste est intact."""
    import logging.config
    from ksocle.admin import journal
    # uvicorn reconfigure ses journaux au démarrage : le filtre posé par socle.installer doit rester
    try:
        from uvicorn.config import LOGGING_CONFIG
        logging.config.dictConfig(LOGGING_CONFIG)
    except ImportError:
        pass
    j = logging.getLogger('uvicorn.access')
    assert any(isinstance(f, journal.FiltreLiaison) for f in j.filters)
    vus = []

    class Garde(logging.Handler):
        def emit(self, record):
            vus.append(record.getMessage())
    g = Garde()
    j.addHandler(g)
    j.setLevel(logging.INFO)
    try:
        j.info('%s - "%s %s HTTP/%s" %d', '192.0.2.7:5050', 'GET',
               '/auth/callback?code=SECRET-CODE-123&state=ETAT-456&iss=https%3A%2F%2Fidp', '1.1', 302)
        j.info('%s - "%s %s HTTP/%s" %d', '192.0.2.7:5050', 'GET', '/api/v1/audit?q=code', '1.1', 200)
    finally:
        j.removeHandler(g)
    lignes = vus
    assert 'SECRET-CODE-123' not in lignes[0] and 'ETAT-456' not in lignes[0]
    assert '/auth/callback?code=***&state=***&iss=https%3A%2F%2Fidp' in lignes[0] and lignes[0].endswith('302')
    assert lignes[1].endswith('/api/v1/audit?q=code HTTP/1.1" 200')
    assert journal.masquer('/x?a=1&session_state=abc&Code=Z') == '/x?a=1&session_state=***&Code=***'
    assert journal.masquer('/logout?id_token_hint=eyJ.a.b&client_id=c') == '/logout?id_token_hint=***&client_id=c'
    assert journal.masquer_journal_acces() is journal.masquer_journal_acces()        # posé une seule fois


def test_ports_locaux_et_verity_coupe(tmp_path):
    """Revue A2 : 127.0.0.53 et ::ffff:127.0.0.1 sont locaux ; systemd.verity=no n'est jamais « verity actif »."""
    from ksocle.admin import securite
    net = tmp_path / 'proc/net'
    net.mkdir(parents=True)
    tete = '  sl  local_address rem_address   st\n'
    (net / 'tcp').write_text(tete + '0: 3500007F:0035 00000000:0000 0A\n')
    (net / 'tcp6').write_text(tete + '0: 0000000000000000FFFF00000100007F:1F90 00000000000000000000000000000000:0000 0A\n'
                              '1: 00000000000000000000000001000000:0019 00000000000000000000000000000000:0000 0A\n'
                              '2: 00000000000000000000000000000000:01BB 00000000000000000000000000000000:0000 0A\n')
    (tmp_path / 'proc/cmdline').write_text('roothash=abc systemd.verity=no ro')
    d = securite.durcissement_detecte(None, tmp_path)
    assert d['verity'] == {'etat': 'ko', 'code': 'inactif'}
    assert {(x['port'], x['portee']) for x in d['ports']['ports']} == {(53, 'local'), (8080, 'local'), (25, 'local'),
                                                                      (443, 'toutes')}
    assert d['ports']['n'] == 1


def test_controle_manuel_limite(appli):
    """A1-3 : « Vérifier maintenant » une fois toutes les 5 minutes au plus (429)."""
    from fastapi.testclient import TestClient
    app, socle, _ = appli
    with TestClient(app) as c:
        assert c.post('/api/v1/security/check', json={}, headers=H).status_code == 202
        _attendre(c)
        r = c.post('/api/v1/security/check', json={}, headers=H)
        assert r.status_code == 429 and r.json()['key'] == 'securite.trop_tot'


def test_echec_du_controle_signale(appli, monkeypatch):
    """A1-1/A3-4 : une exception inattendue laisse le résultat précédent avec l'erreur en tête et lève une alerte."""
    app, socle, _ = appli
    se = socle.securite
    se.controler('essai')
    monkeypatch.setattr(cve, 'trier', lambda c: (_ for _ in ()).throw(TypeError('piège')))
    with pytest.raises(TypeError):
        se.controler('planifie')
    r = se.publique()['resultat']
    assert r['erreurs'][0] == {'source': 'controle', 'cle': 'securite.echec', 'params': {'e': 'TypeError'}}
    assert [p['code'] for p in se.problemes()] == ['securite.echec']
    monkeypatch.setattr(cve, 'trier', TRIER)
    se.controler('essai')
    assert not any(p['code'] == 'securite.echec' for p in se.problemes())


def test_import_pendant_un_controle(appli, tmp_path):
    """A1-5 : import refusé (409) pendant un contrôle ; le fichier reçu est effacé."""
    from ksocle.admin.messages import Refus
    app, socle, _ = appli
    se = socle.securite
    f = tmp_path / 'recu'
    f.write_bytes(gzip.compress(json.dumps(BASE).encode()))
    se._verrou.acquire()
    try:
        with pytest.raises(Refus) as e:
            se.importer(f, 'json.gz')
        assert e.value.code == 409 and not f.exists()
    finally:
        se._verrou.release()


def test_vex_sans_cible_signale(tmp_path):
    """A3-1 : déclaration VEX sans cible du SBOM : écartée et signalée, la CVE reste affichée."""
    sbom = tmp_path / 'sbom.cdx.json'
    sbom.write_text(json.dumps(bom()))
    vex = tmp_path / 'vex.json'
    vex.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "vulnerabilities": [
        {"id": "CVE-2026-0001", "analysis": {"state": "not_affected", "justification": "code_not_present"},
         "affects": [{"ref": "urn:cdx:x/1#absent"}]},
        {"id": "CVE-2026-0003", "analysis": {"state": "not_affected", "justification": "code_not_present"},
         "affects": [{"ref": "urn:cdx:x/1#r1"}]}]}))
    app, socle = _demarrer(tmp_path / 'd', sbom=str(sbom), vex=str(vex))
    try:
        socle.securite._f('debian.json.gz').write_bytes(gzip.compress(json.dumps(BASE).encode()))
        res = socle.securite.controler('essai')
        st = {x['id']: x['statut'] for x in res['constats']}
        assert st['CVE-2026-0001'] != 'non_concerne' and st.get('CVE-2026-0003', 'non_concerne') == 'non_concerne'
        assert {'source': 'vex', 'cle': 'securite.vex_cible', 'params': {'f': 'vex.json', 'n': 1}} in res['erreurs']
    finally:
        socle.stock.fermer()


def test_syslog_sans_caractere_de_controle(appli, monkeypatch):
    from types import SimpleNamespace
    from ksocle.admin import securite
    app, socle, _ = appli
    envoyes = []

    class So:
        def __init__(self, *a):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def sendto(self, b, adr):
            envoyes.append(b)
    monkeypatch.setattr(securite, 'socket', SimpleNamespace(
        gethostname=lambda: 'hote\nfaux', SOCK_DGRAM=2, socket=So,
        getaddrinfo=lambda *a, **k: [(2, 2, 17, '', ('192.0.2.1', 514))]))
    socle.securite.poser({'syslog': {'actif': True, 'serveur': 'syslog.exemple.lan', 'port': 514}})
    socle.securite._syslog(1, 'CVE-1\n<12>1 faux sshd: Accepted')
    assert len(envoyes) == 1 and b'\n' not in envoyes[0] and b'hote-faux' in envoyes[0]


def test_alerte_qui_leve_ne_bloque_pas_les_suivantes(appli, monkeypatch):
    """A3-3 : une alerte dont l'envoi lève une exception non prévue n'empêche pas les autres d'être traitées."""
    app, socle, _ = appli
    al = socle.alertes
    monkeypatch.setattr(al, 'cfg', lambda: dict(type(al).cfg(al), actif=True))
    vus = []

    def envoyer(sujet, texte, c=None):
        vus.append(sujet)
        if len(vus) == 1:
            raise ValueError('en-tête invalide')
    monkeypatch.setattr(al, 'envoyer', envoyer)
    al.sources = [lambda: [{'cle': 'a', 'code': 'securite.echec', 'params': {'e': 'x'}},
                           {'cle': 'b', 'code': 'securite.echec', 'params': {'e': 'y'}}]]
    al.verifier = None
    al.tour()
    assert len(vus) == 2


def test_rien_compare_n_est_pas_aucune_cve(appli):
    """Contrôle quotidien sans aucune base (réglage d'usine) : la page ne doit pas dire « aucune CVE »."""
    app, socle, _ = appli
    res = socle.securite.controler('planifie')
    assert res['constats'] == [] and res['couverture']['total'] > 0
    assert res['couverture']['compares'] == 0 and res['couverture']['complete'] is False
    socle.alertes.tour()
    assert socle.alertes.problemes() == []              # accès jamais demandé : la page le dit, pas d'alerte à répétition


def test_panne_des_bases_leve_une_alerte_puis_la_retire(appli):
    app, socle, _ = appli
    socle.securite.poser({'actif': True})

    class Panne:
        def telecharger(self, url, dest):
            raise cve.ErreurCve('securite.injoignable', url=url, e='timeout')

        def json(self, *a, **k):
            raise cve.ErreurCve('securite.injoignable', url='osv', e='timeout')
    socle.securite.client = Panne()
    res = socle.securite.controler('planifie')
    socle.alertes.tour()
    p = socle.alertes.problemes()
    assert [x['code'] for x in p] == ['securite.non_compares'] and p[0]['params']['n'] == res['couverture']['total']
    assert 'non comparé' in p[0]['titre_fr'] and 'not compared' in p[0]['titre_en']
    # base Debian déjà là : ses paquets comptent comme comparés, les autres non
    socle.securite._f('debian.json.gz').write_bytes(gzip.compress(json.dumps(BASE).encode()))
    c = socle.securite.controler('planifie')['couverture']
    assert 0 < c['compares'] < c['total'] and not c['complete']
    faux = FauxClient([FICHE])
    faux.telecharger = lambda url, dest: dest.write_bytes(gzip.compress(json.dumps(BASE).encode())) and {'date': None}
    socle.securite.client = faux
    assert socle.securite.controler('planifie')['couverture']['complete'] is True
    socle.alertes.tour()
    assert not [x for x in socle.alertes.problemes() if x['code'] == 'securite.non_compares']


def test_dpkg_query_refuse_est_dit(appli, monkeypatch, tmp_path):
    """Service qui n'a pas le droit d'exécuter dpkg-query : la page dit que les paquets Debian ne sont pas contrôlés."""
    app, socle, _ = appli
    statut = tmp_path / 'status'
    statut.write_text('Package: bash\n')
    monkeypatch.setattr(cve, 'ETAT_DPKG', statut)

    def refus(*a, **k):
        raise PermissionError('dpkg-query')
    monkeypatch.setattr(cve.subprocess, 'run', refus)
    socle.securite.dpkg = True
    monkeypatch.setattr(cve, 'inventaire_image', lambda *a: [])
    socle.securite.importer(_base_debian(tmp_path), 'debian.json')
    res = socle.securite.controler('planifie')
    assert 'securite.dpkg_illisible' in [e['cle'] for e in res['erreurs']] and res['couverture']['complete'] is False
    statut.unlink()                                          # pas une machine Debian : rien à dire
    assert 'securite.dpkg_illisible' not in [e['cle'] for e in socle.securite.controler('planifie')['erreurs']]


def _base_debian(tmp_path):
    f = tmp_path / 'debian.json'
    f.write_text(json.dumps(BASE))
    return f


def test_failles_rattachees_a_leur_image(monkeypatch):
    """Appliance à deux images : l'image à mettre à jour est dite pour chaque faille ; ailleurs, rien n'est ajouté."""
    from ksocle import cve
    from ksocle.admin.securite import rattacher
    monkeypatch.setattr(cve, "inventaire_dpkg", lambda *a: [{"nom": "openssl"}, {"nom": "libc6"}])
    c = [{"ecosysteme": "debian", "binaires": ["openssl"]}, {"ecosysteme": "debian", "paquet": "python3-jwt"},
         {"ecosysteme": "PyPI", "paquet": "httpx"}, {"ecosysteme": "debian", "paquet": "inconnu"}]
    monkeypatch.setattr(cve, "inventaire_image", lambda *a: [])
    rattacher(c)
    assert not any("images" in x for x in c)
    monkeypatch.setattr(cve, "inventaire_image", lambda *a: [{"nom": "python3-jwt"}])
    rattacher(c)
    assert [x["images"] for x in c] == [["socle"], ["appli"], ["appli"], ["socle"]]
