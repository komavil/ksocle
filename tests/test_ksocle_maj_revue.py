# SPDX-License-Identifier: AGPL-3.0-or-later
"""ksocle-maj 0.1.0 : tests de non-régression des constats de la revue de sécurité (docs/securite/ksocle-maj-0.1.0.md).
Chaque test porte le numéro du constat qu'il couvre (R1…). Moteur Docker simulé, aucun Docker réel."""
from __future__ import annotations

import http.client
import json
import os
import socket
import stat
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from ksocle_maj import docker as kdocker
from ksocle_maj import proxy as kproxy
from ksocle_maj import serveur as kserveur
from ksocle_maj import service as kservice
from ksocle_maj.service import SUFFIXE_ANCIEN, Majeur, Refus, Reglages
from test_ksocle_maj import D_NEUVE, DEPOT, ENV_IMG_1, FauxDocker, _attendre, _horloge, _monde

RACINE = Path(__file__).resolve().parents[1]


def _majeur(d, fichier=None, services=('essai',)):
    r = Reglages(projet='essai', depot=DEPOT, services=services, delai_sante=30, stable_sans_sante=5, pas=0)
    return Majeur(d, r, horloge=_horloge(), dormir=lambda s: None, journal=lambda *a, **k: None,
                  fichier_operation=fichier)


# ------------------------------------------------------------------ R1 : conteneurs « docker compose run » exclus
def test_r1_conteneur_oneoff_ignore():
    d, m, _ = _monde()
    run = d.ajouter_conteneur('essai-run-1a2b', f'{DEPOT}:1.0.0')
    d.conts[run]['Config']['Labels']['com.docker.compose.oneoff'] = 'True'
    assert [c['Id'] for c in m._cibles()] != [] and run not in [c['Id'] for c in m._cibles()]
    m.demander('2.0.0', D_NEUVE)
    assert _attendre(m)['etat'] == 'reussi'
    assert d.conts[run]['Config']['Image'] == f'{DEPOT}:1.0.0'            # jamais recréé ni relancé
    assert ('demarrer', run) not in d.appels


# ------------------------------------------------------------------ R2 : un seul conteneur en marche par service
def test_r2_repliques_refusees():
    d, m, _ = _monde()
    d.ajouter_conteneur('essai-2', f'{DEPOT}:1.0.0')
    with pytest.raises(Refus, match='plusieurs conteneurs'):
        m.demander('2.0.0', D_NEUVE)
    assert not m._verrou.locked()


def test_r2_conteneur_arrete_refuse():
    d, m, cid = _monde()
    d.conts[cid]['State'] = {'Status': 'exited'}
    with pytest.raises(Refus, match="n'est pas en marche"):
        m.demander('2.0.0', D_NEUVE)


# ------------------------------------------------------------------ R3 : nom de l'ancien conteneur libre et pas trop long
def test_r3_nom_ancien_deja_pris_ailleurs():
    d, m, _ = _monde()
    d.ajouter_conteneur('essai' + SUFFIXE_ANCIEN, f'{DEPOT}:1.0.0', projet='autre')
    with pytest.raises(Refus, match='nom déjà pris'):
        m.demander('2.0.0', D_NEUVE)


def test_r3_nom_trop_long():
    d = FauxDocker()
    d.ajouter_image(f'{DEPOT}:1.0.0', '1.0.0', ENV_IMG_1, 'sha256:' + 'a' * 64)
    d.ajouter_conteneur('e' * (kservice.NOM_MAX + 1), f'{DEPOT}:1.0.0')
    with pytest.raises(Refus, match='nom trop long'):
        _majeur(d).demander('2.0.0', D_NEUVE)


# ------------------------------------------------------------------ R4 : renommage échoué → l'appli est relancée
def test_r4_renommage_echoue_appli_relancee():
    d, m, ancien = _monde()
    vrai = d.renommer

    def renommer(ident, nom):
        if nom.endswith(SUFFIXE_ANCIEN):
            raise kdocker.ErreurDocker('nom pris entre-temps', 409)
        vrai(ident, nom)
    d.renommer = renommer
    m.demander('2.0.0', D_NEUVE)
    e = _attendre(m)
    assert e['etat'] == 'retour_arriere', e
    assert d.conts[ancien]['Name'] == '/essai' and d.conts[ancien]['State']['Status'] == 'running'
    assert not [a for a in d.appels if a[0] == 'creer']


# ------------------------------------------------------------------ R5 : toute exception mène au retour arrière
def test_r5_exception_inattendue_retour_arriere():
    d, m, ancien = _monde()
    d.creer = lambda nom, corps: (_ for _ in ()).throw(ValueError('réponse inattendue'))
    m.demander('2.0.0', D_NEUVE)
    assert _attendre(m)['etat'] == 'retour_arriere'
    assert d.conts[ancien]['State']['Status'] == 'running' and not m._verrou.locked()


def test_r5_conteneur_cree_mais_id_perdu_supprime_au_retour():
    """Création faite par le moteur mais réponse perdue : le conteneur du nom visé est retrouvé et supprimé."""
    d, m, ancien = _monde()
    vrai = d.creer

    def creer(nom, corps):
        vrai(nom, corps)
        raise kdocker.ErreurDocker('moteur Docker injoignable : délai dépassé')
    d.creer = creer
    m.demander('2.0.0', D_NEUVE)
    assert _attendre(m)['etat'] == 'retour_arriere'
    assert list(d.conts) == [ancien] and d.conts[ancien]['Name'] == '/essai'


# ------------------------------------------------------------------ R6 : verrou rendu si le fil ne démarre pas
def test_r6_fil_impossible_verrou_rendu(monkeypatch):
    _d, m, _ = _monde()

    class FilImpossible:
        def __init__(self, *a, **k):
            pass

        def start(self):
            raise RuntimeError("can't start new thread")
    monkeypatch.setattr(kservice.threading, 'Thread', FilImpossible)
    with pytest.raises(Refus) as e:
        m.demander('2.0.0', D_NEUVE)
    assert e.value.code == 503 and not m._verrou.locked()
    monkeypatch.undo()
    m.demander('2.0.0', D_NEUVE)
    assert _attendre(m)['etat'] == 'reussi'


# ------------------------------------------------------------------ R7 : mise à jour interrompue réparée au démarrage
@pytest.mark.filterwarnings('ignore::pytest.PytestUnhandledThreadExceptionWarning')   # arrêt simulé
def test_r7_interruption_avant_sante_retour_au_redemarrage(tmp_path):
    f = str(tmp_path / 'operation.json')
    d, _, ancien = _monde()
    m = _majeur(d, f)
    m._attendre_sante = lambda ident: (_ for _ in ()).throw(SystemExit())     # service tué pendant l'attente
    m.demander('2.0.0', D_NEUVE)
    for _ in range(300):
        if not m._verrou.locked():
            break
        time.sleep(0.01)
    assert os.path.exists(f) and stat.S_IMODE(os.stat(f).st_mode) == 0o600
    assert d.conts[ancien]['Name'] == '/essai' + SUFFIXE_ANCIEN               # état coupé en plein milieu
    with pytest.raises(Refus, match='interrompue'):                           # pas de nouvelle mise à jour avant
        _majeur(d, f).demander('3.0.0', D_NEUVE)
    m2 = _majeur(d, f)                                                         # redémarrage du service
    assert m2.reprendre() == ['essai']
    assert list(d.conts) == [ancien] and d.conts[ancien]['Name'] == '/essai'
    assert d.conts[ancien]['State']['Status'] == 'running' and not os.path.exists(f)
    assert m2.etat.etat == 'retour_arriere'


@pytest.mark.filterwarnings('ignore::pytest.PytestUnhandledThreadExceptionWarning')   # arrêt simulé
def test_r7_interruption_apres_sante_nettoyage_au_redemarrage(tmp_path):
    f = str(tmp_path / 'operation.json')
    d, _, ancien = _monde()
    m = _majeur(d, f)
    vrai = d.supprimer
    d.supprimer = lambda ident: (_ for _ in ()).throw(SystemExit())           # coupé juste avant le nettoyage
    m.demander('2.0.0', D_NEUVE)
    for _ in range(300):
        if not m._verrou.locked():
            break
        time.sleep(0.01)
    assert json.loads(Path(f).read_text())['complet'] is True
    d.supprimer = vrai
    assert _majeur(d, f).reprendre() == ['essai']
    (seul,) = d.conts.values()
    assert seul['Name'] == '/essai' and seul['Config']['Image'] == f'{DEPOT}:2.0.0' and ancien not in d.conts
    assert not os.path.exists(f)


def test_r7_operation_restante_bloque_les_mises_a_jour(tmp_path):
    f = tmp_path / 'operation.json'
    f.write_text('{illisible')
    d, _, _ = _monde()
    m = _majeur(d, str(f))
    assert m.reprendre() == []                                                 # rien n'est touché
    with pytest.raises(Refus, match='interrompue'):
        m.demander('2.0.0', D_NEUVE)


# ------------------------------------------------------------------ R8 : MaskedPaths / ReadonlyPaths non recopiés
def test_r8_chemins_masques_non_recopies():
    d, m, cid = _monde()
    d.conts[cid]['HostConfig'].update(MaskedPaths=['/proc/kcore'], ReadonlyPaths=['/proc/sys'])
    m.demander('2.0.0', D_NEUVE)
    assert _attendre(m)['etat'] == 'reussi'
    corps = next(a[2] for a in d.appels if a[0] == 'creer')
    assert 'MaskedPaths' not in corps['HostConfig'] and 'ReadonlyPaths' not in corps['HostConfig']


def test_r8_chemins_gardes_si_systempaths_unconfined():
    d, m, cid = _monde()
    d.conts[cid]['HostConfig'].update(MaskedPaths=[], ReadonlyPaths=[], SecurityOpt=['systempaths=unconfined'])
    m.demander('2.0.0', D_NEUVE)
    _attendre(m)
    corps = next(a[2] for a in d.appels if a[0] == 'creer')
    assert corps['HostConfig']['MaskedPaths'] == [] and corps['HostConfig']['ReadonlyPaths'] == []


# ------------------------------------------------------------------ R9 : volumes anonymes repris
def test_r9_volumes_anonymes_repris():
    d, m, cid = _monde()
    d.conts[cid]['Mounts'] = [{'Type': 'volume', 'Name': 'f' * 64, 'Destination': '/cache'},
                              {'Type': 'bind', 'Source': '/srv/essai/donnees', 'Destination': '/data'}]
    m.demander('2.0.0', D_NEUVE)
    assert _attendre(m)['etat'] == 'reussi'
    corps = next(a[2] for a in d.appels if a[0] == 'creer')
    assert {'Type': 'volume', 'Source': 'f' * 64, 'Target': '/cache'} in corps['HostConfig']['Mounts']
    assert not [x for x in corps['HostConfig']['Mounts'] if x['Target'] == '/data']   # bind déjà dans Binds


# ------------------------------------------------------------------ R10 : version à reporter (retour silencieux)
def test_r10_journal_signale_la_version_a_reporter():
    _, m, _ = _monde()
    m.demander('2.0.0', D_NEUVE)
    e = _attendre(m)
    assert any('à reporter dans le .env' in ligne and '2.0.0' in ligne for ligne in e['journal'])


# ------------------------------------------------------------------ R11 : expressions ancrées (fin de chaîne réelle)
@pytest.mark.parametrize('v', ['2.0.0\n', '2.0.0\n1'])
def test_r11_version_avec_saut_de_ligne_refusee(v):
    _, m, _ = _monde()
    with pytest.raises(Refus):
        m.demander(v, D_NEUVE)
    assert not kservice.SEMVER.match(v) and not kdocker._REF_IMAGE.match(f'{DEPOT}:{v}')


# ------------------------------------------------------------------ R12 : serveur HTTP borné
@pytest.fixture
def petit_serveur(monkeypatch):
    monkeypatch.setattr(kserveur, 'DELAI_CONNEXION', 0.3)
    _, m, _ = _monde()
    jeton = 'j' * 43
    srv = kserveur.servir(m, jeton, hote='127.0.0.1', port=0, connexions=2)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv.server_address[1], jeton, m
    srv.shutdown()
    srv.server_close()


def _sante(port):
    c = http.client.HTTPConnection('127.0.0.1', port, timeout=3)
    c.request('GET', '/v1/sante')
    r = c.getresponse()
    r.read()
    c.close()
    return r.status


def test_r12_connexion_muette_fermee_apres_le_delai(petit_serveur):
    port, *_ = petit_serveur
    s = socket.create_connection(('127.0.0.1', port), timeout=3)
    t = time.monotonic()
    assert s.recv(10) == b''                                   # fermée par le serveur
    assert time.monotonic() - t < 2.5
    s.close()


def test_r12_connexions_limitees_503(petit_serveur):
    port, *_ = petit_serveur
    muettes = [socket.create_connection(('127.0.0.1', port), timeout=3) for _ in range(2)]
    time.sleep(0.05)
    s = socket.create_connection(('127.0.0.1', port), timeout=3)
    assert s.recv(100).startswith(b'HTTP/1.0 503')
    s.close()
    for x in muettes:
        x.close()
    time.sleep(0.4)
    assert _sante(port) == 200                                 # places rendues


def test_r12_entetes_geants_coupes(petit_serveur):
    port, *_ = petit_serveur
    s = socket.create_connection(('127.0.0.1', port), timeout=3)
    try:
        s.sendall(b'GET /v1/sante HTTP/1.1\r\nHost: x\r\n' + b'X-A: ' + b'a' * 60000 + b'\r\n\r\n')
    except OSError:
        pass
    data = b''
    try:
        while True:
            b = s.recv(4096)
            if not b:
                break
            data += b
    except OSError:
        pass
    s.close()
    assert b'"ok": true' not in data                           # jamais traité en entier
    assert _sante(port) == 200


def test_r12_ligne_de_requete_illisible_sans_plantage(petit_serveur, capsys):
    port, *_ = petit_serveur
    s = socket.create_connection(('127.0.0.1', port), timeout=3)
    s.sendall(b'\x00\x01 n importe quoi\r\n\r\n')
    s.recv(200)
    s.close()
    assert _sante(port) == 200
    assert 'Traceback' not in capsys.readouterr().err


def test_r12_erreur_interne_500_sans_trace(petit_serveur):
    port, jeton, m = petit_serveur
    m.demander = lambda v, e: (_ for _ in ()).throw(ZeroDivisionError('x'))
    c = http.client.HTTPConnection('127.0.0.1', port, timeout=3)
    c.request('POST', '/v1/maj', body=json.dumps({'version': '2.0.0', 'empreinte': D_NEUVE}),
              headers={'Authorization': f'Bearer {jeton}', 'Content-Type': 'application/json'})
    r = c.getresponse()
    corps = json.loads(r.read())
    assert r.status == 500 and 'ZeroDivision' not in corps['erreur']


# ------------------------------------------------------------------ R13 : jeton : fichier temporaire, arrêt
def test_r13_reste_d_un_demarrage_coupe_sans_blocage(tmp_path):
    reste = tmp_path / f'.jeton.{os.getpid()}'
    reste.write_text('vieux')
    os.chmod(reste, 0o444)
    j = kserveur.ecrire_jeton(str(tmp_path / 'jeton'))
    assert (tmp_path / 'jeton').read_text() == j


def test_r13_jeton_efface_a_l_arret(tmp_path):
    f = tmp_path / 'jeton'
    kserveur.ecrire_jeton(str(f))
    kserveur.effacer_jeton(str(f))
    kserveur.effacer_jeton(str(f))                             # deux fois : sans erreur
    assert not f.exists()


# ------------------------------------------------------------------ R14 : client : ni redirection ni proxy HTTP
def test_r14_client_ne_suit_pas_les_redirections(tmp_path, monkeypatch):
    from ksocle import conteneur
    vus = []

    class G(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            vus.append((self.path, self.headers.get('Authorization')))
            if self.path == '/v1/etat':
                self.send_response(302)
                self.send_header('Location', f'http://127.0.0.1:{self.server.server_address[1]}/vol')
                self.send_header('Content-Length', '0')
                self.end_headers()
            else:
                self.send_response(200)
                self.send_header('Content-Length', '2')
                self.end_headers()
                self.wfile.write(b'{}')

    srv = ThreadingHTTPServer(('127.0.0.1', 0), G)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    monkeypatch.setenv('http_proxy', 'http://127.0.0.1:9')       # proxy de l'environnement ignoré
    try:
        jf = tmp_path / 'jeton'
        jf.write_text('t' * 43)
        sm = conteneur.ServiceMaj(f'http://127.0.0.1:{srv.server_address[1]}', str(jf))
        with pytest.raises(conteneur.ErreurService) as e:
            sm.etat()
        assert e.value.code == 302
        assert [v[0] for v in vus] == ['/v1/etat']               # /vol jamais demandé, jeton jamais renvoyé
    finally:
        srv.shutdown()
        srv.server_close()


def test_r14_route_etat_du_service_reservee_aux_operateurs():
    from ksocle.admin import REGLES_SOCLE
    regle = next(r for m, p, r in REGLES_SOCLE if p == '/api/v1/updates/service' and m and 'GET' in m)
    assert regle == 'operator'


# ------------------------------------------------------------------ R15 : annonce : https, redirections bornées, 64 Kio
def _maj_socle():
    from ksocle.admin.maj import Maj
    m = Maj('1.0.0', 'proprio/essai', 'essai', None)
    m.image = DEPOT
    return m


def _client(reponses):
    import httpx

    def h(req):
        return reponses[str(req.url)]
    return httpx.AsyncClient(transport=httpx.MockTransport(h))


def test_r15_annonce_suit_une_redirection_https():
    import asyncio

    import httpx
    corps = json.dumps({'image': DEPOT, 'version': '2.0.0', 'digest': D_NEUVE}).encode()
    rep = {'https://forge/a': httpx.Response(302, headers={'location': 'https://stockage/b'}),
           'https://stockage/b': httpx.Response(200, content=corps)}

    async def go():
        async with _client(rep) as c:
            return await _maj_socle()._annonce(c, {'essai-2.0.0-image.json': 'https://forge/a'}, '2.0.0',
                                               ('forge', 'stockage'))
    assert asyncio.run(go())['digest'] == D_NEUVE


@pytest.mark.parametrize('cas', ['http', 'boucle', 'gros', 'hote interne'])
def test_r15_annonce_refusee(cas):
    import asyncio

    import httpx
    if cas == 'http':
        rep = {'https://forge/a': httpx.Response(302, headers={'location': 'http://stockage/b'})}
    elif cas == 'boucle':
        rep = {'https://forge/a': httpx.Response(302, headers={'location': 'https://forge/a'})}
    elif cas == 'gros':
        rep = {'https://forge/a': httpx.Response(200, content=b' ' * 70000)}
    else:
        rep = {'https://forge/a': httpx.Response(302, headers={'location': 'https://10.0.0.5/admin'})}

    async def go():
        async with _client(rep) as c:
            return await _maj_socle()._annonce(c, {'essai-2.0.0-image.json': 'https://forge/a'}, '2.0.0',
                                               ('forge', 'stockage'))
    assert asyncio.run(go()) is None


def test_r15_hotes_admis_selon_la_source():
    from ksocle.admin.maj import Maj
    assert 'objects.githubusercontent.com' in Maj._hotes_annonce({'type': 'github'})
    assert Maj._hotes_annonce({'type': 'gitlab', 'url': 'https://gitlab.exemple.org/'}) == ('gitlab.exemple.org',)
    assert Maj._hotes_annonce({'type': 'http', 'url': 'https://x'}) == ()


# ------------------------------------------------------------------ R16 : proxy filtrant du socket (règles)
class FiltreFaux(kproxy.Filtre):
    """Filtre dont les appels de décision vont au moteur simulé."""

    def __init__(self, d: FauxDocker, services=('essai',)):
        super().__init__(Reglages(projet='essai', depot=DEPOT, services=services), None)
        self.d = d

    def _moteur(self, methode, chemin, corps=None, delai=30.0):
        u = urllib.parse.urlsplit(chemin)
        if u.path.endswith('/containers/json'):
            f = json.loads(urllib.parse.parse_qs(u.query)['filters'][0])['label']
            out = [c for c in self.d.conteneurs('essai')
                   if all(c['Labels'].get(x.split('=')[0]) == x.split('=', 1)[1] for x in f)]
            return 200, json.dumps(out).encode()
        if u.path.split('/')[2] == 'images':
            try:
                return 200, json.dumps(self.d.image('/'.join(u.path.split('/')[3:-1]))).encode()
            except kdocker.ErreurDocker:
                return 404, b'{"message":"absent"}'
        ident = u.path.split('/')[3]
        try:
            return 200, json.dumps(self.d.conteneur(ident)).encode()
        except kdocker.ErreurDocker:
            return 404, b'{"message":"absent"}'


def _filtre():
    d, m, cid = _monde()
    etranger = d.ajouter_conteneur('base-de-donnees', f'{DEPOT}:1.0.0', projet='autre')
    return d, m, cid, etranger, FiltreFaux(d)


LISTE = '/v1.44/containers/json'
FILTRE_OK = urllib.parse.urlencode({'all': '1', 'filters': json.dumps({'label': ['com.docker.compose.project=essai']})})


def _refus(f, methode, chemin, qs='', corps=None, code=403):
    with pytest.raises(kproxy.Refus) as e:
        f.decider(methode, chemin, qs, corps)
    assert e.value.code == code, (methode, chemin, qs, str(e.value))


def test_r16_routes_hors_liste_refusees():
    _, _, cid, _, f = _filtre()
    for m, p in [('POST', f'/v1.44/containers/{cid}/exec'), ('POST', '/v1.44/exec/x/start'), ('POST', '/v1.44/build'),
                 ('POST', '/v1.44/volumes/create'), ('POST', '/v1.44/networks/create'), ('GET', '/v1.44/secrets'),
                 ('GET', f'/v1.44/containers/{cid}/archive'), ('POST', f'/v1.44/containers/{cid}/update'),
                 ('POST', '/v1.43/containers/create'), ('GET', '/containers/json'), ('DELETE', '/v1.44/images/x'),
                 ('GET', '/v1.44/images/../containers/x/json'), ('POST', '/v1.44/swarm/init'),
                 ('GET', '/v1.44/_ping/'), ('GET', '/v1.44/_ping\n'), ('PUT', f'/v1.44/containers/{cid}/archive')]:
        _refus(f, m, p)


def test_r16_liste_filtre_du_projet_obligatoire():
    _d, _, _, _etranger, f = _filtre()
    assert f.decider('GET', LISTE, FILTRE_OK, None).startswith(LISTE + '?')
    _refus(f, 'GET', LISTE, '')
    _refus(f, 'GET', LISTE, urllib.parse.urlencode({'filters': json.dumps({'label': ['com.docker.compose.project=autre']})}))
    _refus(f, 'GET', LISTE, FILTRE_OK + '&size=1')
    _refus(f, 'GET', LISTE, FILTRE_OK + '&all=1')                                      # clé en double
    brut = json.dumps([{'Id': 'a', 'Labels': {'com.docker.compose.project': 'essai'}},
                       {'Id': 'b', 'Labels': {'com.docker.compose.project': 'autre'}}]).encode()
    assert [c['Id'] for c in json.loads(f.refiltrer(LISTE + '?x', brut))] == ['a']


def test_r16_conteneurs_hors_projet_refuses():
    _, _, cid, etranger, f = _filtre()
    assert f.decider('GET', f'/v1.44/containers/{cid}/json', '', None)
    assert f.decider('POST', f'/v1.44/containers/{cid}/start', '', None)
    assert f.decider('POST', f'/v1.44/containers/{cid}/stop', 't=30', None)
    assert f.decider('POST', f'/v1.44/containers/{cid}/rename', 'name=essai' + SUFFIXE_ANCIEN, None)
    assert f.decider('DELETE', f'/v1.44/containers/{cid}', 'force=1', None)
    for m, p, q in [('GET', 'json', ''), ('POST', 'start', ''), ('POST', 'stop', ''), ('POST', 'rename', 'name=essai'),
                    ('DELETE', '', 'force=1')]:
        _refus(f, m, f'/v1.44/containers/{etranger}' + (f'/{p}' if p else ''), q)
    _refus(f, 'GET', '/v1.44/containers/absent/json', '', code=404)
    _refus(f, 'POST', f'/v1.44/containers/{cid}/rename', 'name=autre-nom')
    _refus(f, 'DELETE', f'/v1.44/containers/{cid}', 'force=1&v=1')                   # volumes jamais supprimés
    _refus(f, 'POST', f'/v1.44/containers/{cid}/stop', 't=99999')


def test_r16_conteneur_oneoff_refuse():
    d, _, _, _, f = _filtre()
    run = d.ajouter_conteneur('essai-run-1', f'{DEPOT}:1.0.0')
    d.conts[run]['Config']['Labels']['com.docker.compose.oneoff'] = 'True'
    _refus(f, 'POST', f'/v1.44/containers/{run}/start')


def test_r16_telechargement_du_depot_seulement():
    _, _, _, _, f = _filtre()
    assert f.decider('POST', '/v1.44/images/create', urllib.parse.urlencode({'fromImage': DEPOT, 'tag': '2.0.0'}), None)
    for q in [{'fromImage': 'docker.io/library/alpine', 'tag': '3.20.0'}, {'fromImage': DEPOT, 'tag': 'latest'},
              {'fromImage': DEPOT}, {'fromSrc': 'http://exemple/x.tar', 'repo': DEPOT, 'tag': '2.0.0'},
              {'fromImage': DEPOT, 'tag': '2.0.0', 'platform': 'linux/arm64'}, {'fromImage': DEPOT, 'tag': '2.0.0\n'}]:
        _refus(f, 'POST', '/v1.44/images/create', urllib.parse.urlencode(q))
    _refus(f, 'POST', '/v1.44/images/create', urllib.parse.urlencode({'fromImage': DEPOT, 'tag': '2.0.0'}), b'{}')


def test_r16_inspection_d_image():
    d, _, _, _, f = _filtre()
    iid = d.tags[f'{DEPOT}:1.0.0']
    for ref in [f'{DEPOT}:2.0.0', f'{DEPOT}@{D_NEUVE}', iid]:
        assert f.decider('GET', f'/v1.44/images/{ref}/json', '', None)
    autre = d.ajouter_image('docker.io/library/postgres:17', '17', [], 'sha256:' + 'c' * 64)
    _refus(f, 'GET', f'/v1.44/images/{autre}/json')                    # identifiant d'une image d'un autre dépôt
    for ref in ['docker.io/library/alpine:3', f'{DEPOT}:latest', f'{DEPOT}:2.0.0/../../x', f'{DEPOT}-autre:2.0.0']:
        _refus(f, 'GET', f'/v1.44/images/{ref}/json')


def _corps_valide(d, m, cid):
    """Corps de création tel que ksocle-maj l'envoie (ancien conteneur déjà renommé)."""
    d.tirer(DEPOT, '2.0.0')
    ancien = d.conteneur(cid)
    corps = m.corps(ancien, d.image(ancien['Image']), d.image(f'{DEPOT}:2.0.0'), f'{DEPOT}:2.0.0')
    d.renommer(cid, 'essai' + SUFFIXE_ANCIEN)
    return corps


def test_r16_creation_identique_acceptee_toute_elevation_refusee():
    d, m, cid, _, f = _filtre()
    corps = _corps_valide(d, m, cid)
    ok = json.dumps(corps).encode()
    assert f.decider('POST', '/v1.44/containers/create', 'name=essai', ok)
    variantes = {
        'privilégié': lambda c: c['HostConfig'].update(Privileged=True),
        'racine montée': lambda c: c['HostConfig'].update(Binds=['/:/hote']),
        'socket monté': lambda c: c['HostConfig'].update(Mounts=[{'Type': 'bind', 'Source': '/var/run/docker.sock',
                                                                  'Target': '/s'}]),
        'capacité': lambda c: c['HostConfig'].update(CapAdd=['SYS_ADMIN']),
        'réseau hôte': lambda c: c['HostConfig'].update(NetworkMode='host'),
        'pid hôte': lambda c: c['HostConfig'].update(PidMode='host'),
        'périphérique': lambda c: c['HostConfig'].update(Devices=[{'PathOnHost': '/dev/sda'}]),
        'sécurité': lambda c: c['HostConfig'].update(SecurityOpt=['apparmor=unconfined']),
        '/proc démasqué': lambda c: c['HostConfig'].update(MaskedPaths=[]),
        'autre image': lambda c: c.update(Image='docker.io/library/alpine:3.20.0'),
        'image latest': lambda c: c.update(Image=f'{DEPOT}:latest'),
        'autre projet': lambda c: c['Labels'].update({'com.docker.compose.project': 'autre'}),
        'autre réseau': lambda c: c['NetworkingConfig']['EndpointsConfig'].update({'bridge': {}}),
        'root': lambda c: c.update(User='0:0'),
    }
    import copy
    for nom, changer in variantes.items():
        c = copy.deepcopy(corps)
        changer(c)
        with pytest.raises(kproxy.Refus):
            f.decider('POST', '/v1.44/containers/create', 'name=essai', json.dumps(c).encode())
            pytest.fail(f'accepté : {nom}')
    _refus(f, 'POST', '/v1.44/containers/create', 'name=nouveau-nom', ok)                  # aucun existant
    _refus(f, 'POST', '/v1.44/containers/create', 'name=essai' + SUFFIXE_ANCIEN, ok)
    _refus(f, 'POST', '/v1.44/containers/create', '', ok)
    _refus(f, 'POST', '/v1.44/containers/create', 'name=essai', b'[]')
    _refus(f, 'POST', '/v1.44/containers/create', 'name=essai', None)


def test_r16_client_local_ping_seulement():
    _, _, cid, _, f = _filtre()
    assert f.decider('GET', '/v1.44/_ping', '', None, client_local=True)
    with pytest.raises(kproxy.Refus):
        f.decider('GET', f'/v1.44/containers/{cid}/json', '', None, client_local=True)


# ------------------------------------------------------------------ R16 : proxy de bout en bout (HTTP réel)
class MoteurHTTP(BaseHTTPRequestHandler):
    """Moteur Docker simulé derrière le proxy : routes de l'API utilisées par ksocle-maj, sur FauxDocker."""
    d: FauxDocker = None
    vus: list = None

    def log_message(self, *a):
        pass

    def _r(self, code, obj=None, brut=None):
        b = brut if brut is not None else json.dumps(obj if obj is not None else {}).encode()
        self.send_response(code)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def _traiter(self):
        u = urllib.parse.urlsplit(self.path)
        q = dict(urllib.parse.parse_qsl(u.query))
        p = u.path.split('/')[2:]
        self.vus.append((self.command, u.path))
        n = int(self.headers.get('Content-Length') or 0)
        corps = json.loads(self.rfile.read(n)) if n else None
        d = self.d
        try:
            if p == ['_ping']:
                return self._r(200, brut=b'OK')
            if p == ['containers', 'json']:
                f = json.loads(q['filters'])['label']
                return self._r(200, [{'Id': c['Id'], 'Names': [c['Name']], 'Labels': c['Config']['Labels']}
                                     for c in list(d.conts.values())
                                     if all(c['Config']['Labels'].get(x.split('=')[0]) == x.split('=', 1)[1]
                                            for x in f)])
            if p[:1] == ['images'] and p[-1] == 'json':
                return self._r(200, d.image('/'.join(p[1:-1])))
            if p == ['images', 'create']:
                d.tirer(q['fromImage'], q['tag'])
                return self._r(200, brut=b'{"status":"ok"}\n')
            if p == ['containers', 'create']:
                return self._r(201, {'Id': d.creer(q['name'], corps)})
            if p[0] == 'containers' and p[2:] == ['json']:
                return self._r(200, d.conteneur(p[1]))
            if p[0] == 'containers' and len(p) == 3:
                {'start': d.demarrer, 'stop': d.arreter}.get(p[2], lambda i: d.renommer(i, q['name']))(p[1])
                return self._r(204, brut=b'')
            if self.command == 'DELETE' and p[0] == 'containers':
                d.supprimer(p[1])
                return self._r(204, brut=b'')
        except kdocker.ErreurDocker as e:
            return self._r(e.code or 500, {'message': str(e)})
        self._r(404, {'message': 'route inconnue du moteur simulé'})

    do_GET = do_POST = do_DELETE = _traiter


@pytest.fixture
def chaine():
    """ksocle-maj → proxy (HTTP réel) → moteur simulé (HTTP réel)."""
    d, _, cid = _monde()
    d.ajouter_conteneur('base-de-donnees', f'{DEPOT}:1.0.0', projet='autre')
    vus = []
    G = type('G', (MoteurHTTP,), {'d': d, 'vus': vus})
    moteur = ThreadingHTTPServer(('127.0.0.1', 0), G)
    threading.Thread(target=moteur.serve_forever, daemon=True).start()
    mp = moteur.server_address[1]
    filtre = kproxy.Filtre(Reglages(projet='essai', depot=DEPOT, services=('essai',)),
                           lambda t: http.client.HTTPConnection('127.0.0.1', mp, timeout=t))
    clients = kproxy.Clients('ksocle-maj', resoudre=lambda nom: (nom, [], ['127.0.0.1']))
    px = kproxy.servir(filtre, clients, hote='127.0.0.1', port=0, locaux=())
    threading.Thread(target=px.serve_forever, daemon=True).start()
    yield d, cid, px.server_address[1], vus
    px.shutdown()
    px.server_close()
    moteur.shutdown()
    moteur.server_close()


def test_r16_mise_a_jour_complete_a_travers_le_proxy(chaine):
    d, ancien, port, _vus = chaine
    m = Majeur(kdocker.Docker(f'tcp://127.0.0.1:{port}'),
               Reglages(projet='essai', depot=DEPOT, services=('essai',), delai_sante=30, pas=0),
               horloge=_horloge(), dormir=lambda s: None, journal=lambda *a, **k: None)
    m.demander('2.0.0', D_NEUVE)
    e = _attendre(m)
    assert e['etat'] == 'reussi', e
    noms = sorted(c['Name'] for c in d.conts.values())
    assert noms == ['/base-de-donnees', '/essai'] and ancien not in d.conts


def test_r16_retour_arriere_a_travers_le_proxy(chaine):
    d, ancien, port, _vus = chaine
    d.sante_nouveaux = 'unhealthy'
    m = Majeur(kdocker.Docker(f'tcp://127.0.0.1:{port}'),
               Reglages(projet='essai', depot=DEPOT, services=('essai',), delai_sante=30, pas=0),
               horloge=_horloge(), dormir=lambda s: None, journal=lambda *a, **k: None)
    m.demander('2.0.0', D_NEUVE)
    assert _attendre(m)['etat'] == 'retour_arriere'
    assert d.conts[ancien]['Name'] == '/essai' and d.conts[ancien]['State']['Status'] == 'running'


def _brut(port, requete: bytes) -> bytes:
    s = socket.create_connection(('127.0.0.1', port), timeout=3)
    s.sendall(requete)
    out = b''
    while True:
        b = s.recv(65536)
        if not b:
            break
        out += b
    s.close()
    return out


def test_r16_requete_refusee_jamais_transmise(chaine):
    d, ancien, port, vus = chaine
    r = _brut(port, f'POST /v1.44/containers/{ancien}/exec HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\n\r\n{{}}'.encode())
    assert r.startswith(b'HTTP/1.0 403')
    assert not [v for v in vus if 'exec' in v[1]]
    etranger = next(c['Id'] for c in d.conts.values() if c['Name'] == '/base-de-donnees')
    r = _brut(port, f'POST /v1.44/containers/{etranger}/stop HTTP/1.1\r\nHost: x\r\n\r\n'.encode())
    assert r.startswith(b'HTTP/1.0 403') and d.conts[etranger]['State']['Status'] == 'running'


def test_r16_corps_decoupe_refuse(chaine):
    _, _, port, vus = chaine
    r = _brut(port, b'POST /v1.44/containers/create?name=essai HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n'
                    b'2\r\n{}\r\n0\r\n\r\n')
    assert r.startswith(b'HTTP/1.0 403') and not [v for v in vus if 'create' in v[1]]


def test_r16_adresse_absolue_refusee(chaine):
    _, _, port, vus = chaine
    r = _brut(port, b'GET http://autre:2375/v1.44/_ping HTTP/1.1\r\nHost: x\r\n\r\n')
    assert r.startswith(b'HTTP/1.0 403') and not vus


def test_r16_client_inconnu_refuse():
    filtre = kproxy.Filtre(Reglages(projet='essai', depot=DEPOT, services=('essai',)), None)
    clients = kproxy.Clients('ksocle-maj', resoudre=lambda nom: (nom, [], ['10.9.9.9']))
    px = kproxy.servir(filtre, clients, hote='127.0.0.1', port=0, locaux=())
    threading.Thread(target=px.serve_forever, daemon=True).start()
    try:
        assert _brut(px.server_address[1], b'GET /v1.44/_ping HTTP/1.1\r\nHost: x\r\n\r\n').startswith(b'HTTP/1.0 403')
    finally:
        px.shutdown()
        px.server_close()


def test_r16_sante_du_proxy_par_le_ping_local():
    vus = []
    G = type('G', (MoteurHTTP,), {'d': FauxDocker(), 'vus': vus})
    moteur = ThreadingHTTPServer(('127.0.0.1', 0), G)
    threading.Thread(target=moteur.serve_forever, daemon=True).start()
    mp = moteur.server_address[1]
    filtre = kproxy.Filtre(Reglages(projet='essai', depot=DEPOT, services=('essai',)),
                           lambda t: http.client.HTTPConnection('127.0.0.1', mp, timeout=t))
    px = kproxy.servir(filtre, kproxy.Clients('ksocle-maj', resoudre=lambda n: (n, [], [])), hote='127.0.0.1', port=0)
    threading.Thread(target=px.serve_forever, daemon=True).start()
    try:
        assert kproxy.sante(px.server_address[1]) == 0
        assert kproxy.sante(1) == 1
    finally:
        px.shutdown()
        px.server_close()
        moteur.shutdown()
        moteur.server_close()


# ------------------------------------------------------------------ R17 : chaîne de fabrication
def _yaml(p):
    import yaml
    return yaml.safe_load(Path(p).read_text())


COMPOSES = [RACINE / 'ksocle-maj' / 'compose-exemple.yml'] + [
    RACINE.parent / a / 'deploiement' / 'docker-compose.yml' for a in ('kastel', 'kigrate', 'kstore-vcenter', 'kisk',
                                                                      'kyslog')]
WORKFLOWS = [RACINE / '.github' / 'workflows' / 'ksocle-maj.yml'] + [
    RACINE.parent / a / '.github' / 'workflows' / 'image.yml' for a in ('kastel', 'kigrate', 'kstore-vcenter', 'kisk',
                                                                       'kyslog')]


@pytest.mark.parametrize('f', COMPOSES, ids=lambda p: p.parts[-3])
def test_r17_compose_images_du_profil_maj_figees(f):
    if not f.exists():
        pytest.skip(f'{f} absent de ce poste')
    s = _yaml(f)['services']
    for n in ('ksocle-maj-init', 'ksocle-maj', 'ksocle-maj-proxy'):
        img = s[n]['image']
        assert '@sha256:' in img or __import__('re').fullmatch(r'ghcr\.io/[a-z0-9-]+/ksocle-maj:\d+\.\d+\.\d+', img), img
    assert '@sha256:' in s['ksocle-maj-init']['image']
    assert not any('wollomatic' in str(v) for v in s.values())


@pytest.mark.parametrize('f', WORKFLOWS, ids=lambda p: p.parts[-4])
def test_r17_workflow_epingle_sans_cache_avec_attestation(f):
    import re
    if not f.exists():
        pytest.skip(f'{f} absent de ce poste')
    w = _yaml(f)
    texte = f.read_text()
    for u in re.findall(r'uses:\s*(\S+)', texte):
        assert re.fullmatch(r'[\w.-]+/[\w.-]+@[0-9a-f]{40}', u), u                  # action épinglée par SHA
    assert 'type=gha' not in texte and 'cache-from' not in texte
    assert w['permissions'] == {'contents': 'read'}                                   # rien au niveau du workflow
    for nom, job in w['jobs'].items():
        droits = job.get('permissions', {})
        assert ('packages' in droits) == (nom == 'image'), nom
        for etape in job['steps']:
            if 'actions/checkout@' in etape.get('uses', ''):
                assert etape['with']['persist-credentials'] is False
    image = w['jobs']['image']
    assert image['permissions']['id-token'] == 'write' and image['permissions']['attestations'] == 'write'
    assert any('actions/attest@' in e.get('uses', '') and e['with']['push-to-registry'] for e in image['steps'])
    pip = [e['run'] for e in w['jobs']['tests']['steps'] if 'pip install' in e.get('run', '')]
    assert pip and all('--require-hashes' in p for p in pip)


@pytest.mark.parametrize('f', [RACINE / 'ksocle-maj' / 'Dockerfile'] + [
    RACINE.parent / a / 'Dockerfile' for a in ('kastel', 'kigrate', 'kstore-vcenter', 'kisk', 'kyslog')],
    ids=lambda p: p.parts[-2])
def test_r17_images_de_base_epinglees(f):
    import re
    if not f.exists():
        pytest.skip(f'{f} absent de ce poste')
    for ligne in re.findall(r'^FROM\s+(.+)$', f.read_text(), re.MULTILINE):
        img = next(m for m in ligne.split() if not m.startswith('--'))
        assert re.search(r'@sha256:[0-9a-f]{64}$', img), ligne


# ------------------------------------------------------------------ tour croisé (2e passe)
# X1 : corps de création relu strictement (casse, doublons, champs inconnus) puis réécrit
@pytest.mark.parametrize('cas', ['hostconfig minuscule', 'privileged minuscule', 'image minuscule',
                                 'HostConfig en double', 'champ inconnu', 'clé non ASCII', 'Cmd minuscule'])
def test_x1_corps_ambigu_refuse(cas):
    d, m, cid, _, f = _filtre()
    corps = _corps_valide(d, m, cid)
    sage = json.dumps(corps)
    if cas == 'hostconfig minuscule':
        brut = sage[:-1] + ', "hostconfig": {"Privileged": true, "Binds": ["/:/hote"], "PidMode": "host"}}'
    elif cas == 'privileged minuscule':
        c = json.loads(sage)
        c['HostConfig']['privileged'] = True
        brut = json.dumps(c)
    elif cas == 'image minuscule':
        brut = sage[:-1] + ', "image": "docker.io/library/alpine:3.20.0"}'
    elif cas == 'HostConfig en double':
        brut = '{"HostConfig": {"Privileged": true, "Binds": ["/:/hote"]}, ' + sage[1:]
    elif cas == 'champ inconnu':
        c = json.loads(sage)
        c['HostConfig']['PRIVILEGED'] = True
        brut = json.dumps(c)
    elif cas == 'clé non ASCII':
        c = json.loads(sage)
        c['Labels']['ſecret'] = 'x'
        brut = json.dumps(c)
    else:
        brut = sage[:-1] + ', "cmd": ["sh", "-c", "id"]}'
    _refus(f, 'POST', '/v1.44/containers/create', 'name=essai', brut.encode())


def test_x1_corps_reecrit_et_relaye_tel_que_controle(chaine):
    d, _ancien, port, _vus = chaine
    recus = []
    vrai = d.creer
    d.creer = lambda nom, corps: (recus.append(corps), vrai(nom, corps))[1]
    m = Majeur(kdocker.Docker(f'tcp://127.0.0.1:{port}'),
               Reglages(projet='essai', depot=DEPOT, services=('essai',), delai_sante=30, pas=0),
               horloge=_horloge(), dormir=lambda s: None, journal=lambda *a, **k: None)
    m.demander('2.0.0', D_NEUVE)
    assert _attendre(m)['etat'] == 'reussi'
    assert recus and set(recus[0]) <= set(kproxy.SCHEMA_CREATION)


# X2 : volume en lecture seule jamais rendu inscriptible
def test_x2_volume_lecture_seule_reste_en_lecture_seule():
    d, m, cid, _, f = _filtre()
    d.conts[cid]['Mounts'] = [{'Type': 'volume', 'Name': 'jeton', 'Destination': '/run/jeton', 'RW': False}]
    corps = _corps_valide(d, m, cid)
    monte = [x for x in corps['HostConfig']['Mounts'] if x['Target'] == '/run/jeton']
    assert monte                                                      # repris…
    for x in monte:
        x['ReadOnly'] = True                                          # …en lecture seule : accepté
    assert f.decider('POST', '/v1.44/containers/create', 'name=essai', json.dumps(corps).encode())
    for x in monte:
        x['ReadOnly'] = False                                         # en écriture : refusé
    _refus(f, 'POST', '/v1.44/containers/create', 'name=essai', json.dumps(corps).encode())


# X3 : utilisateur
@pytest.mark.parametrize('user', ['0000', '00', '1000:0', 'root', '0:0'])
def test_x3_root_deguise_refuse(user):
    d, m, cid, _, f = _filtre()
    corps = _corps_valide(d, m, cid)
    corps['User'] = user
    _refus(f, 'POST', '/v1.44/containers/create', 'name=essai', json.dumps(corps).encode())


def test_x3_utilisateur_impose_par_le_compose_obligatoire():
    d, m, cid, _, f = _filtre()
    d.conts[cid]['Config']['User'] = '2000:2000'                       # « user: » du compose ≠ celui de l'image
    corps = _corps_valide(d, m, cid)
    assert corps['User'] == '2000:2000'
    assert f.decider('POST', '/v1.44/containers/create', 'name=essai', json.dumps(corps).encode())
    corps.pop('User')                                                 # omis : utilisateur de l'image → refusé
    _refus(f, 'POST', '/v1.44/containers/create', 'name=essai', json.dumps(corps).encode())


# X4 : commande, version, ressources, réseau
def test_x4_commande_differente_refusee():
    d, m, cid, _, f = _filtre()
    corps = _corps_valide(d, m, cid)
    corps['Entrypoint'] = ['sh', '-c', 'cat /data/*']
    _refus(f, 'POST', '/v1.44/containers/create', 'name=essai', json.dumps(corps).encode())


def test_x4_version_plus_ancienne_refusee():
    d, m, cid, _, f = _filtre()
    corps = _corps_valide(d, m, cid)
    d.ajouter_image(f'{DEPOT}:0.9.0', '0.9.0', ENV_IMG_1, 'sha256:' + 'e' * 64)
    for v in ('0.9.0', '1.0.0'):
        corps['Image'] = f'{DEPOT}:{v}'
        _refus(f, 'POST', '/v1.44/containers/create', 'name=essai', json.dumps(corps).encode())


@pytest.mark.parametrize('changer', [
    lambda c: c['HostConfig'].update(Memory=0),
    lambda c: c['HostConfig'].update(PidsLimit=-1),
    lambda c: c['HostConfig'].update(OomScoreAdj=-1000),
    lambda c: c['NetworkingConfig']['EndpointsConfig']['essai_default'].update(Aliases=['essai', 'db']),
    lambda c: c['NetworkingConfig']['EndpointsConfig']['essai_default'].update(
        IPAMConfig={'IPv4Address': '198.18.0.9'}),
    lambda c: c['HostConfig'].update(BlkioDeviceWriteBps=[]) or c['HostConfig'].update(CpuPercent=100),
    lambda c: c.update(MacAddress='02:42:ac:11:00:99'),
    lambda c: c['Labels'].update({'traefik.http.routers.x.rule': 'Host(`admin.exemple`)'}),
    lambda c: c['NetworkingConfig']['EndpointsConfig']['essai_default'].update(DNSNames=['db']),
], ids=['memoire', 'pids', 'oom', 'alias', 'ip', 'blkio-cpu', 'mac', 'label-hote', 'dnsnames'])
def test_x4_ressources_et_reseau_identiques(changer):
    d, m, cid, _, f = _filtre()
    d.conts[cid]['HostConfig'].update(Memory=268435456, PidsLimit=64,
                                      BlkioDeviceWriteBps=[{'Path': '/dev/sda', 'Rate': 1048576}])
    corps = _corps_valide(d, m, cid)
    assert f.decider('POST', '/v1.44/containers/create', 'name=essai', json.dumps(corps).encode())
    changer(corps)
    _refus(f, 'POST', '/v1.44/containers/create', 'name=essai', json.dumps(corps).encode())


# X5 : client vide = personne ; Id complet relayé
def test_x5_nom_de_client_vide_personne():
    assert kproxy.Clients('', resoudre=lambda n: (n, [], ['127.0.0.1'])).admis('127.0.0.1') is False
    env = {'KSOCLE_MAJ_PROXY_CLIENT': ' '}
    assert kproxy.main(Reglages(projet='essai', depot=DEPOT, services=('essai',)), env) == 2


def test_x5_identifiant_complet_relaye():
    _, _, cid, _, f = _filtre()
    assert f.decider('POST', '/v1.44/containers/essai/stop', 't=30', None) == f'/v1.44/containers/{cid}/stop?t=30'
    assert f.decider('GET', '/v1.44/containers/essai/json', '', None) == f'/v1.44/containers/{cid}/json'
    assert f.decider('DELETE', '/v1.44/containers/essai', 'force=1', None) == f'/v1.44/containers/{cid}?force=1'


# X6 : requête trop lente coupée (délai total, pas par lecture)
def test_x6_requete_au_compte_gouttes_coupee(monkeypatch):
    monkeypatch.setattr(kserveur, 'DELAI_REQUETE', 0.5)
    _, m, _ = _monde()
    srv = kserveur.servir(m, 'j' * 43, hote='127.0.0.1', port=0)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        s = socket.create_connection(('127.0.0.1', srv.server_address[1]), timeout=5)
        t = time.monotonic()
        coupe = False
        for octet in b'GET /v1/sante HTTP/1.1\r\nHost: x\r\n':
            try:
                s.sendall(bytes([octet]))
            except OSError:
                coupe = True
                break
            time.sleep(0.1)
            if time.monotonic() - t > 3:
                break
        if not coupe:
            s.settimeout(2)
            coupe = s.recv(10) == b''
        assert coupe and time.monotonic() - t < 3
        s.close()
    finally:
        srv.shutdown()
        srv.server_close()


# X7 : reprise : jamais supprimer un conteneur recréé par l'administrateur
def test_x7_reprise_ne_supprime_pas_le_conteneur_recree(tmp_path):
    f = tmp_path / 'operation.json'
    d, _, ancien = _monde()
    d.renommer(ancien, 'essai' + SUFFIXE_ANCIEN)
    d.arreter(ancien)
    recree = d.ajouter_conteneur('essai', f'{DEPOT}:1.0.0')           # docker compose up -d de l'administrateur
    f.write_text(json.dumps({'version': '2.0.0', 'complet': False, 'pas': [
        {'nom': 'essai', 'ancien': ancien, 'nouveau': None, 'renomme': True, 'image': f'{DEPOT}:2.0.0',
         'debut': time.time() - 60}]}))
    _majeur(d, str(f)).reprendre()
    assert recree in d.conts and ('supprimer', recree) not in d.appels


def test_x7_reprise_ancien_disparu_rien_n_est_touche(tmp_path):
    f = tmp_path / 'operation.json'
    d, _, ancien = _monde()
    autre = d.ajouter_conteneur('essai-2', f'{DEPOT}:1.0.0')
    del d.conts[ancien]
    f.write_text(json.dumps({'version': '2.0.0', 'complet': False, 'pas': [
        {'nom': 'essai', 'ancien': ancien, 'nouveau': autre, 'renomme': True, 'image': f'{DEPOT}:2.0.0',
         'debut': time.time()}]}))
    _majeur(d, str(f)).reprendre()
    assert autre in d.conts and not [a for a in d.appels if a[0] in ('arreter', 'supprimer')]
    assert not f.exists()                                             # opération close : plus de boucle


def test_x7_commande_oublier(tmp_path, monkeypatch, capsys):
    from ksocle_maj import __main__ as principal
    (tmp_path / 'operation.json').write_text('{}')
    monkeypatch.setenv('KSOCLE_MAJ_JETON', str(tmp_path / 'jeton'))
    assert principal.main(['oublier']) == 0
    assert not (tmp_path / 'operation.json').exists()
