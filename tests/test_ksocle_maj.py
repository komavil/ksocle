# SPDX-License-Identifier: AGPL-3.0-or-later
"""ksocle-maj : service de mise à jour des applis Docker Compose, avec un moteur Docker simulé (aucun Docker réel)."""
from __future__ import annotations

import copy
import http.client
import itertools
import json
import os
import stat
import sys
import threading
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'ksocle-maj'))

from ksocle_maj import __main__ as principal
from ksocle_maj import docker as kdocker
from ksocle_maj.serveur import Garde, ecrire_jeton, servir
from ksocle_maj.service import SUFFIXE_ANCIEN, Majeur, Refus, Reglages, depot_de

DEPOT = 'ghcr.io/proprio/essai'
D_NEUVE = 'sha256:' + 'b' * 64
D_ANCIENNE = 'sha256:' + 'a' * 64
ENV_IMG_1 = ['PATH=/usr/local/bin:/usr/bin', 'ESSAI_DEFAUT=ancien']
ENV_IMG_2 = ['PATH=/usr/local/bin:/usr/bin', 'ESSAI_DEFAUT=nouveau']


class FauxDocker:
    """Moteur Docker en mémoire : conteneurs, images, santé programmable."""

    def __init__(self):
        self.ids = (f'{n:064x}' for n in itertools.count(1))
        self.conts: dict[str, dict] = {}
        self.images: dict[str, dict] = {}
        self.tags: dict[str, str] = {}
        self.appels: list[tuple] = []
        self.sante_nouveaux = 'healthy'      # santé donnée aux conteneurs créés
        self.digest_publie = D_NEUVE
        self.version_publiee = None           # étiquette de version de l'image publiée (défaut : celle du tag)
        self.erreur_tirage = None
        self.lock = threading.Lock()

    # ---- fabrication de l'état initial
    def ajouter_image(self, ref: str, version: str, env, digest: str) -> str:
        iid = 'sha256:' + next(self.ids)
        self.images[iid] = {'Id': iid, 'RepoDigests': [f'{depot_de(ref)}@{digest}'],
                            'Config': {'Env': list(env), 'Cmd': ['serve'], 'User': '1000:1000',
                                       'Healthcheck': {'Test': ['CMD', 'sonde']},
                                       'Labels': {'org.opencontainers.image.version': version,
                                                  'org.opencontainers.image.source': 'https://github.com/proprio/essai'}}}
        self.tags[ref] = iid
        return iid

    def ajouter_conteneur(self, nom: str, ref: str, projet='essai', service='essai', env_en_plus=()):
        iid = self.tags[ref]
        img = self.images[iid]['Config']
        cid = next(self.ids)
        self.conts[cid] = {
            'Id': cid, 'Name': '/' + nom, 'Image': iid, 'RestartCount': 0,
            'Config': {'Image': ref, 'Hostname': nom, 'Env': img['Env'] + list(env_en_plus), 'Cmd': img['Cmd'],
                       'User': img['User'], 'Healthcheck': img['Healthcheck'],
                       'Labels': {**img['Labels'], 'com.docker.compose.project': projet,
                                  'com.docker.compose.service': service, 'com.docker.compose.image': iid}},
            'HostConfig': {'Binds': ['/srv/essai/donnees:/data'], 'PortBindings': {'8080/tcp': [{'HostPort': '8099'}]},
                           'ReadonlyRootfs': True, 'CapDrop': ['ALL'], 'NetworkMode': f'{projet}_default'},
            'NetworkSettings': {'Networks': {f'{projet}_default': {'Aliases': [service, cid[:12]]}}},
            'State': {'Status': 'running', 'Health': {'Status': 'healthy'}}}
        return cid

    # ---- API simulée
    def _trouve(self, ident):
        for c in self.conts.values():
            if c['Id'] == ident or c['Name'] == '/' + ident:
                return c
        raise kdocker.ErreurDocker(f'conteneur {ident} absent', 404)

    def conteneurs(self, projet):
        self.appels.append(('liste', projet))
        return [{'Id': c['Id'], 'Names': [c['Name']], 'Labels': c['Config']['Labels']} for c in self.conts.values()
                if c['Config']['Labels'].get('com.docker.compose.project') == projet]

    def conteneur(self, ident):
        return copy.deepcopy(self._trouve(ident))

    def image(self, ref):
        iid = self.tags.get(ref, ref)
        if iid not in self.images:
            raise kdocker.ErreurDocker(f'image {ref} absente', 404)
        return copy.deepcopy(self.images[iid])

    def tirer(self, depot, etiquette):
        self.appels.append(('tirer', depot, etiquette))
        if self.erreur_tirage:
            raise kdocker.ErreurDocker(self.erreur_tirage)
        self.ajouter_image(f'{depot}:{etiquette}', self.version_publiee or etiquette, ENV_IMG_2, self.digest_publie)

    def creer(self, nom, corps):
        self.appels.append(('creer', nom, copy.deepcopy(corps)))
        if any(c['Name'] == '/' + nom for c in self.conts.values()):
            raise kdocker.ErreurDocker('nom déjà pris', 409)
        cid = next(self.ids)
        cfg = {k: v for k, v in corps.items() if k not in ('HostConfig', 'NetworkingConfig')}
        self.conts[cid] = {'Id': cid, 'Name': '/' + nom, 'Image': self.tags[corps['Image']], 'RestartCount': 0,
                           'Created': time.strftime('%Y-%m-%dT%H:%M:%S.123456789Z', time.gmtime()),
                           'Config': cfg, 'HostConfig': corps['HostConfig'],
                           'NetworkSettings': {'Networks': {}}, 'State': {'Status': 'created'}}
        return cid

    def demarrer(self, ident):
        self.appels.append(('demarrer', ident))
        c = self._trouve(ident)
        neuf = c['Config'].get('Image', '').endswith(':2.0.0')
        c['State'] = {'Status': 'running', 'Health': {'Status': self.sante_nouveaux if neuf else 'healthy'}}

    def arreter(self, ident, delai=30):
        self.appels.append(('arreter', ident))
        self._trouve(ident)['State'] = {'Status': 'exited', 'ExitCode': 0}

    def renommer(self, ident, nom):
        self.appels.append(('renommer', ident, nom))
        self._trouve(ident)['Name'] = '/' + nom

    def supprimer(self, ident):
        self.appels.append(('supprimer', ident))
        del self.conts[self._trouve(ident)['Id']]


def _horloge():
    t = [0.0]

    def h():
        t[0] += 1.0
        return t[0]
    return h


def _monde(**reglages):
    d = FauxDocker()
    d.ajouter_image(f'{DEPOT}:1.0.0', '1.0.0', ENV_IMG_1, D_ANCIENNE)
    cid = d.ajouter_conteneur('essai', f'{DEPOT}:1.0.0', env_en_plus=['ESSAI_URL=https://essai.exemple.org'])
    r = Reglages(projet='essai', depot=DEPOT, services=('essai',), delai_sante=30, stable_sans_sante=5, pas=0,
                 **reglages)
    m = Majeur(d, r, horloge=_horloge(), dormir=lambda s: None, journal=lambda *a, **k: None)
    return d, m, cid


def _attendre(m: Majeur) -> dict:
    for _ in range(500):
        if m.etat.etat != 'en_cours':
            return m.etat.vers_dict()
        time.sleep(0.01)
    raise AssertionError('mise à jour jamais terminée')


# ------------------------------------------------------------------ mise à jour réussie
def test_mise_a_jour_reussie_garde_la_configuration():
    d, m, ancien = _monde()
    assert m.demander('2.0.0', D_NEUVE)['etat'] == 'en_cours'
    e = _attendre(m)
    assert e['etat'] == 'reussi', e
    assert ancien not in d.conts                                  # ancien conteneur supprimé (pas ses volumes)
    (nouveau,) = d.conts.values()
    assert nouveau['Name'] == '/essai' and nouveau['Config']['Image'] == f'{DEPOT}:2.0.0'
    assert nouveau['HostConfig']['Binds'] == ['/srv/essai/donnees:/data']
    assert nouveau['HostConfig']['PortBindings'] == {'8080/tcp': [{'HostPort': '8099'}]}
    assert nouveau['HostConfig']['ReadonlyRootfs'] is True and nouveau['HostConfig']['CapDrop'] == ['ALL']
    corps = next(a[2] for a in d.appels if a[0] == 'creer')
    # variables de l'ancienne image retirées (la nouvelle donne les siennes), variable du compose gardée
    assert corps['Env'] == ['ESSAI_URL=https://essai.exemple.org']
    assert 'Cmd' not in corps and 'Healthcheck' not in corps and 'User' not in corps
    assert 'org.opencontainers.image.version' not in corps['Labels']
    assert corps['Labels']['com.docker.compose.project'] == 'essai'
    assert corps['Labels']['com.docker.compose.image'] == d.tags[f'{DEPOT}:2.0.0']
    assert corps['NetworkingConfig'] == {'EndpointsConfig': {'essai_default': {'Aliases': ['essai']}}}
    # ordre : téléchargement et contrôle avant d'arrêter quoi que ce soit
    ordre = [a[0] for a in d.appels if a[0] != 'liste']
    assert ordre.index('tirer') < ordre.index('arreter') < ordre.index('creer')


def test_conteneur_sans_sante_doit_rester_en_marche():
    d, m, _ = _monde()
    d.sante_nouveaux = None
    m.demander('2.0.0', D_NEUVE)
    assert _attendre(m)['etat'] == 'reussi'


# ------------------------------------------------------------------ retour arrière
def test_sante_en_echec_retour_arriere():
    d, m, ancien = _monde()
    d.sante_nouveaux = 'unhealthy'
    m.demander('2.0.0', D_NEUVE)
    e = _attendre(m)
    assert e['etat'] == 'retour_arriere' and 'unhealthy' in e['erreur']
    assert list(d.conts) == [ancien]                              # nouveau supprimé, ancien seul
    c = d.conts[ancien]
    assert c['Name'] == '/essai' and c['State']['Status'] == 'running'
    assert any('ancienne version remise en service' in ligne for ligne in e['journal'])


def test_sante_jamais_atteinte_retour_arriere():
    d, m, ancien = _monde()
    d.sante_nouveaux = 'starting'
    m.demander('2.0.0', D_NEUVE)
    e = _attendre(m)
    assert e['etat'] == 'retour_arriere' and 'non atteinte' in e['erreur']
    assert list(d.conts) == [ancien] and d.conts[ancien]['Name'] == '/essai'


def test_creation_refusee_retour_arriere():
    d, m, ancien = _monde()
    vrai = d.creer
    d.creer = lambda nom, corps: (_ for _ in ()).throw(kdocker.ErreurDocker('refus du moteur', 500))
    m.demander('2.0.0', D_NEUVE)
    assert _attendre(m)['etat'] == 'retour_arriere'
    assert d.conts[ancien]['Name'] == '/essai' and d.conts[ancien]['State']['Status'] == 'running'
    d.creer = vrai


def test_deux_services_le_second_echoue_les_deux_reviennent():
    d = FauxDocker()
    d.ajouter_image(f'{DEPOT}:1.0.0', '1.0.0', ENV_IMG_1, D_ANCIENNE)
    a = d.ajouter_conteneur('essai', f'{DEPOT}:1.0.0', service='essai')
    b = d.ajouter_conteneur('essai-travail', f'{DEPOT}:1.0.0', service='travail')
    m = Majeur(d, Reglages(projet='essai', depot=DEPOT, services=('essai', 'travail'), delai_sante=30, pas=0),
               horloge=_horloge(), dormir=lambda s: None, journal=lambda *x, **k: None)
    vrai = d.demarrer
    n = {'neufs': 0}

    def demarrer(ident):
        vrai(ident)
        c = d._trouve(ident)
        if c['Config'].get('Image', '').endswith(':2.0.0'):
            n['neufs'] += 1
            if n['neufs'] == 2:
                c['State']['Health']['Status'] = 'unhealthy'
    d.demarrer = demarrer
    m.demander('2.0.0', D_NEUVE)
    assert _attendre(m)['etat'] == 'retour_arriere'
    assert sorted(d.conts) == sorted([a, b])
    assert {d.conts[a]['Name'], d.conts[b]['Name']} == {'/essai', '/essai-travail'}


# ------------------------------------------------------------------ refus (aucune action sur les conteneurs)
def _sans_action(d: FauxDocker) -> bool:
    return not any(x[0] in ('arreter', 'creer', 'renommer', 'supprimer') for x in d.appels)


def test_refus_autre_depot():
    d = FauxDocker()
    d.ajouter_image('ghcr.io/autre/image:1.0.0', '1.0.0', ENV_IMG_1, D_ANCIENNE)
    d.ajouter_conteneur('essai', 'ghcr.io/autre/image:1.0.0')
    m = Majeur(d, Reglages(projet='essai', depot=DEPOT, services=('essai',)), journal=lambda *a, **k: None)
    with pytest.raises(Refus, match='autre dépôt'):
        m.demander('2.0.0', D_NEUVE)
    assert _sans_action(d) and not any(x[0] == 'tirer' for x in d.appels)


@pytest.mark.parametrize('version, empreinte, motif', [
    ('1.0.0', D_NEUVE, 'pas plus récente'),
    ('0.9.9', D_NEUVE, 'pas plus récente'),
    ('2.0', D_NEUVE, 'SemVer'),
    ('2.0.0-rc.1', D_NEUVE, 'SemVer'),
    ('v2.0.0', D_NEUVE, 'SemVer'),
    ('2.0.0;rm', D_NEUVE, 'SemVer'),
    ('2.0.0', 'sha256:xyz', 'empreinte'),
    ('2.0.0', None, 'obligatoire'),
    ('2.0.0', 'md5:' + 'a' * 32, 'empreinte'),
])
def test_refus_version_ou_empreinte(version, empreinte, motif):
    d, m, _ = _monde()
    with pytest.raises(Refus, match=motif):
        m.demander(version, empreinte)
    assert _sans_action(d) and m.etat.etat == 'inactif'


def test_empreinte_differente_de_la_release():
    d, m, ancien = _monde()
    d.digest_publie = 'sha256:' + 'c' * 64                         # image du dépôt ≠ empreinte annoncée
    m.demander('2.0.0', D_NEUVE)
    e = _attendre(m)
    assert e['etat'] == 'echec' and 'empreinte' in e['erreur']
    assert _sans_action(d) and d.conts[ancien]['State']['Status'] == 'running'


def test_etiquette_de_version_differente():
    d, m, _ = _monde()
    d.version_publiee = '1.9.0'
    m.demander('2.0.0', D_NEUVE)
    e = _attendre(m)
    assert e['etat'] == 'echec' and 'étiquette' in e['erreur'] and _sans_action(d)


def test_source_controlee():
    d, m, _ = _monde(source='https://github.com/autre/essai')
    m.demander('2.0.0', D_NEUVE)
    e = _attendre(m)
    assert e['etat'] == 'echec' and 'source' in e['erreur'] and _sans_action(d)


def test_echec_du_telechargement():
    d, m, _ = _monde()
    d.erreur_tirage = 'manifest unknown'
    m.demander('2.0.0', D_NEUVE)
    assert _attendre(m)['etat'] == 'echec' and _sans_action(d)


def test_seuls_les_services_du_projet():
    d, m, ancien = _monde()
    autre_projet = d.ajouter_conteneur('voisin', f'{DEPOT}:1.0.0', projet='voisin', service='essai')
    autre_service = d.ajouter_conteneur('essai-base', f'{DEPOT}:1.0.0', service='base')
    m.demander('2.0.0', D_NEUVE)
    assert _attendre(m)['etat'] == 'reussi'
    assert d.conts[autre_projet]['Config']['Image'] == f'{DEPOT}:1.0.0'
    assert d.conts[autre_service]['Config']['Image'] == f'{DEPOT}:1.0.0'
    touches = {x[1] for x in d.appels if x[0] in ('arreter', 'renommer', 'supprimer')}
    assert touches == {ancien}


def test_service_absent_refuse():
    _d, m, _ = _monde()
    m.r.services = ('essai', 'manquant')
    with pytest.raises(Refus, match='sans conteneur'):
        m.demander('2.0.0', D_NEUVE)


def test_une_seule_mise_a_jour_a_la_fois():
    d, m, _ = _monde()
    bloque = threading.Event()
    vrai = d.tirer
    d.tirer = lambda depot, etiquette: (bloque.wait(5), vrai(depot, etiquette))
    m.demander('2.0.0', D_NEUVE)
    with pytest.raises(Refus) as e:
        m.demander('2.0.0', D_NEUVE)
    assert e.value.code == 409
    bloque.set()
    assert _attendre(m)['etat'] == 'reussi'


def test_reste_d_une_mise_a_jour_interrompue():
    d, m, ancien = _monde()
    d.renommer(ancien, 'essai' + SUFFIXE_ANCIEN)
    d.arreter(ancien)
    with pytest.raises(Refus, match='interrompue'):
        m.demander('2.0.0', D_NEUVE)
    assert m.reprendre() == ['essai']                             # aucun « essai » : l'ancien revient
    assert d.conts[ancien]['Name'] == '/essai' and d.conts[ancien]['State']['Status'] == 'running'


def test_reprise_ne_touche_rien_si_les_deux_existent():
    d, m, ancien = _monde()
    d.renommer(ancien, 'essai' + SUFFIXE_ANCIEN)
    d.ajouter_conteneur('essai', f'{DEPOT}:1.0.0')
    assert m.reprendre() == []
    assert d.conts[ancien]['Name'] == '/essai' + SUFFIXE_ANCIEN


def test_version_actuelle_illisible_refusee():
    d, m, ancien = _monde()
    del d.conts[ancien]['Config']['Labels']['org.opencontainers.image.version']
    with pytest.raises(Refus, match='illisible'):
        m.demander('2.0.0', D_NEUVE)


# ------------------------------------------------------------------ réglages
@pytest.mark.parametrize('env, motif', [
    ({'KSOCLE_MAJ_PROJET': 'Essai!', 'KSOCLE_MAJ_DEPOT': DEPOT, 'KSOCLE_MAJ_SERVICES': 'essai'}, 'projet'),
    ({'KSOCLE_MAJ_PROJET': 'essai', 'KSOCLE_MAJ_DEPOT': 'ghcr.io/x/y:latest', 'KSOCLE_MAJ_SERVICES': 'essai'}, 'dépôt'),
    ({'KSOCLE_MAJ_PROJET': 'essai', 'KSOCLE_MAJ_DEPOT': DEPOT, 'KSOCLE_MAJ_SERVICES': ''}, 'services'),
    ({'KSOCLE_MAJ_PROJET': 'essai', 'KSOCLE_MAJ_DEPOT': DEPOT, 'KSOCLE_MAJ_SERVICES': 'essai,ksocle-maj'}, 'eux-mêmes'),
    ({'KSOCLE_MAJ_PROJET': 'essai', 'KSOCLE_MAJ_DEPOT': DEPOT, 'KSOCLE_MAJ_SERVICES': 'essai',
      'KSOCLE_MAJ_DELAI_SANTE': '5'}, 'DELAI'),
])
def test_reglages_refuses(env, motif):
    with pytest.raises(ValueError, match=motif):
        principal.reglages(env)


def test_reglages_par_defaut():
    r = principal.reglages({'KSOCLE_MAJ_PROJET': 'essai', 'KSOCLE_MAJ_DEPOT': DEPOT,
                            'KSOCLE_MAJ_SERVICES': 'essai, travail'})
    assert r.services == ('essai', 'travail') and r.exiger_empreinte is True and r.delai_sante == 300


def test_depot_de():
    assert depot_de('ghcr.io/o/a:1.2.3') == 'ghcr.io/o/a'
    assert depot_de('ghcr.io/o/a@sha256:' + 'a' * 64) == 'ghcr.io/o/a'
    assert depot_de('registre.lan:5000/o/a:1') == 'registre.lan:5000/o/a'
    assert depot_de('registre.lan:5000/o/a') == 'registre.lan:5000/o/a'


# ------------------------------------------------------------------ client Docker
@pytest.mark.parametrize('adresse', ['http://proxy:2375', 'tcp://proxy', 'unix://relatif', '', 'tcp://:2375'])
def test_adresse_docker_refusee(adresse):
    with pytest.raises(kdocker.ErreurDocker):
        kdocker.Docker(adresse)


@pytest.mark.parametrize('nom', ['../x', 'a/b', '', 'x y', '-x', 'a' * 200])
def test_nom_de_conteneur_refuse(nom):
    with pytest.raises(kdocker.ErreurDocker):
        kdocker._nom(nom)


@pytest.mark.parametrize('ref', ['../../containers/x', 'ghcr.io/o/a:1.0.0/../json', 'GHCR.IO/o/a', 'a b'])
def test_reference_image_refusee(ref):
    with pytest.raises(kdocker.ErreurDocker):
        kdocker._ref(ref)


def test_client_docker_sur_socket_unix(tmp_path):
    """Client réel contre un faux moteur sur socket Unix : chemins versionnés, filtre d'étiquette, erreur de tirage."""
    import socketserver
    from http.server import BaseHTTPRequestHandler
    vus = []

    class G(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _r(self, code, corps: bytes, ct='application/json'):
            self.send_response(code)
            self.send_header('Content-Type', ct)
            self.send_header('Content-Length', str(len(corps)))
            self.end_headers()
            self.wfile.write(corps)

        def do_GET(self):
            vus.append(('GET', self.path))
            if self.path.startswith('/v1.44/containers/json'):
                return self._r(200, b'[]')
            if self.path == '/v1.44/_ping':
                return self._r(200, b'OK', 'text/plain')
            self._r(404, b'{"message":"absent"}')

        def do_POST(self):
            vus.append(('POST', self.path))
            self._r(200, b'{"status":"Pulling"}\n{"error":"manifest unknown"}\n')

    class S(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
        daemon_threads = True

    chemin = str(tmp_path / 'd.sock')
    srv = S(chemin, G)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        d = kdocker.Docker('unix://' + chemin)
        assert d.ping() is True
        assert d.conteneurs('essai') == []
        assert 'com.docker.compose.project%3Dessai' in vus[-1][1]
        with pytest.raises(kdocker.ErreurDocker, match='HTTP 404 absent'):
            d.conteneur('inconnu')
        with pytest.raises(kdocker.ErreurDocker, match='manifest unknown'):
            d.tirer(DEPOT, '2.0.0')
        assert vus[-1] == ('POST', '/v1.44/images/create?fromImage=ghcr.io%2Fproprio%2Fessai&tag=2.0.0')
    finally:
        srv.shutdown()
        srv.server_close()


# ------------------------------------------------------------------ serveur HTTP
@pytest.fixture
def serveur():
    d, m, _ = _monde()
    jeton = 'jeton-de-test-' + 'x' * 30
    srv = servir(m, jeton, hote='127.0.0.1', port=0)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv.server_address[1], jeton, m, d
    srv.shutdown()
    srv.server_close()


def _req(port, methode, chemin, jeton=None, corps=None, entetes=None):
    c = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
    h = dict(entetes or {})
    if jeton:
        h['Authorization'] = f'Bearer {jeton}'
    donnees = None
    if corps is not None:
        donnees = corps if isinstance(corps, bytes) else json.dumps(corps).encode()
        h.setdefault('Content-Type', 'application/json')
    c.request(methode, chemin, body=donnees, headers=h)
    r = c.getresponse()
    j = json.loads(r.read() or b'{}')
    c.close()
    return r.status, j


def test_sante_publique(serveur):
    port, *_ = serveur
    assert _req(port, 'GET', '/v1/sante') == (200, {'ok': True, 'version': '0.1.1'})


def test_jeton_obligatoire(serveur):
    port, jeton, _m, _d = serveur
    assert _req(port, 'GET', '/v1/etat')[0] == 401
    assert _req(port, 'POST', '/v1/maj', 'faux', {'version': '2.0.0'})[0] == 401
    st, j = _req(port, 'GET', '/v1/etat', jeton)
    assert st == 200 and j['depot'] == DEPOT and j['conteneurs'][0]['version'] == '1.0.0'


def test_trop_de_jetons_faux(serveur):
    port, jeton, *_ = serveur
    for _ in range(5):
        assert _req(port, 'GET', '/v1/etat', 'faux')[0] == 401
    assert _req(port, 'GET', '/v1/etat', jeton)[0] == 429      # même le bon jeton attend


def test_post_maj(serveur):
    port, jeton, m, _d = serveur
    assert _req(port, 'POST', '/v1/maj', jeton, {'version': '2.0.0', 'empreinte': D_NEUVE})[0] == 202
    assert _attendre(m)['etat'] == 'reussi'
    assert _req(port, 'POST', '/v1/maj', jeton, {'version': '2.0.0', 'empreinte': D_NEUVE})[0] == 409


@pytest.mark.parametrize('corps, entetes, code', [
    (b'x' * 5000, None, 413),
    (b'{', None, 400),
    ({'version': '2.0.0', 'image': 'ghcr.io/pirate/x'}, None, 422),        # l'appli ne choisit pas l'image
    ({'version': 2}, None, 422),
    ({'version': '2.0.0', 'empreinte': D_NEUVE}, {'Content-Type': 'text/plain'}, 415),
    ({'version': '../2.0.0', 'empreinte': D_NEUVE}, None, 422),
])
def test_post_corps_refuse(serveur, corps, entetes, code):
    port, jeton, _m, d = serveur
    assert _req(port, 'POST', '/v1/maj', jeton, corps, entetes)[0] == code
    assert _sans_action(d)


def test_methodes_et_routes_inconnues(serveur):
    port, jeton, *_ = serveur
    assert _req(port, 'DELETE', '/v1/maj', jeton)[0] == 405
    assert _req(port, 'GET', '/v1/../etc/passwd', jeton)[0] == 404


def test_garde_se_relache():
    t = [0.0]
    g = Garde(horloge=lambda: t[0])
    for _ in range(5):
        g.echec()
    assert g.bloque()
    t[0] = 61
    assert not g.bloque()


def test_jeton_fichier(tmp_path):
    f = tmp_path / 'jeton'
    j1 = ecrire_jeton(str(f))
    assert f.read_text() == j1 and len(j1) >= 40
    assert stat.S_IMODE(os.stat(f).st_mode) == 0o444
    j2 = ecrire_jeton(str(f))
    assert j2 != j1 and f.read_text() == j2                      # nouveau jeton à chaque démarrage
    assert not [p for p in tmp_path.iterdir() if p.name.startswith('.jeton')]


def test_sans_dependance_externe():
    racine = Path(__file__).resolve().parents[1] / 'ksocle-maj' / 'ksocle_maj'
    autorises = {'copy', 're', 'threading', 'time', 'dataclasses', 'http', 'json', 'socket', 'urllib', 'hmac', 'os',
                 'secrets', 'sys', '__future__', 'contextlib', 'signal', 'datetime'}
    import ast
    for f in racine.glob('*.py'):
        for n in ast.walk(ast.parse(f.read_text())):
            if isinstance(n, ast.Import):
                assert {a.name.split('.')[0] for a in n.names} <= autorises, f
            elif isinstance(n, ast.ImportFrom) and n.level == 0:
                assert n.module.split('.')[0] in autorises, f


# ------------------------------------------------------------------ compose modèle et proxy de socket
def _compose():
    import yaml
    return yaml.safe_load((Path(__file__).resolve().parents[1] / 'ksocle-maj' / 'compose-exemple.yml').read_text())


def test_compose_modele_desactive_par_defaut():
    s = _compose()['services']
    assert 'profiles' not in s['exemple']
    assert all(s[n]['profiles'] == ['maj'] for n in ('ksocle-maj', 'ksocle-maj-proxy', 'ksocle-maj-init'))
    # socket : proxy seul ; l'appli n'a que le jeton, en lecture seule
    for n, svc in s.items():
        a_socket = any('docker.sock' in v for v in svc.get('volumes', []))
        assert a_socket == (n == 'ksocle-maj-proxy'), n
    assert 'ksocle-maj-jeton:/run/ksocle-maj:ro' in s['exemple']['volumes']
    assert set(s['ksocle-maj-proxy']['networks']) == {'maj-docker'}
    assert set(s['ksocle-maj']['networks']) == {'maj', 'maj-docker'}
    reseaux = _compose()['networks']
    assert reseaux['maj']['internal'] and reseaux['maj-docker']['internal']
    for n in ('ksocle-maj', 'ksocle-maj-proxy'):
        assert s[n]['read_only'] and s[n]['cap_drop'] == ['ALL'] and 'no-new-privileges:true' in s[n]['security_opt']
    assert 'ports' not in s['ksocle-maj'] and 'ports' not in s['ksocle-maj-proxy']
    # proxy maison (même image que le service), client unique ksocle-maj
    assert s['ksocle-maj-proxy']['command'] == ['python', '-m', 'ksocle_maj', 'proxy']
    assert s['ksocle-maj-proxy']['image'] == s['ksocle-maj']['image']
    assert s['ksocle-maj-proxy']['environment']['KSOCLE_MAJ_PROXY_CLIENT'] == 'ksocle-maj'
    assert s['ksocle-maj']['depends_on']['ksocle-maj-proxy']['condition'] == 'service_healthy'


