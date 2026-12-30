# SPDX-License-Identifier: AGPL-3.0-or-later
"""ksocle-maj-proxy : proxy filtrant du socket Docker, seul détenteur du socket (python -m ksocle_maj proxy).

Un proxy qui ne regarde que la méthode et le chemin laisse passer, pour une route admise, n'importe quelle requête
et n'importe quel corps : `images/create?fromSrc=<URL>` (téléchargement par le démon, depuis le réseau de l'hôte),
`containers/create` d'un conteneur privilégié qui monte `/`, arrêt ou suppression de n'importe quel conteneur de
l'hôte. Ce proxy lit aussi la requête et le corps, et ne laisse passer que ce dont ksocle-maj a besoin pour UN
projet compose, UN dépôt d'image et SES services :

  GET    /v1.44/_ping
  GET    /v1.44/containers/json          filtre exact « label=com.docker.compose.project=<projet> », réponse
                                          refiltrée (conteneurs du projet seulement)
  GET    /v1.44/containers/<id>/json     conteneur d'un service du projet, sinon 403 (existant) ou 404
  GET    /v1.44/images/<réf>/json        <dépôt>:<X.Y.Z>, <dépôt>@sha256:… ou sha256:<id>
  POST   /v1.44/images/create            fromImage=<dépôt>&tag=<X.Y.Z>, rien d'autre (ni fromSrc, ni repo…)
  POST   /v1.44/containers/create        name=<nom> ; image <dépôt>:<X.Y.Z> ; étiquettes projet + service ; réglages
                                          sensibles (privilèges, capacités, périphériques, espaces de noms, réseau,
                                          montages, sécurité…) identiques à ceux d'un conteneur existant du même
                                          service : on ne recrée que ce qui existait
  POST   /v1.44/containers/<id>/start    conteneur d'un service du projet
  POST   /v1.44/containers/<id>/stop     idem, t=<secondes>
  POST   /v1.44/containers/<id>/rename   idem, name=<nom actuel sans suffixe> ou <nom>-ksocle-ancien
  DELETE /v1.44/containers/<id>          idem, force=1 seulement (jamais v=1 : volumes gardés)

Tout le reste : 403. Client admis : le service ksocle-maj (nom résolu sur le réseau interne) ; 127.0.0.1 seulement
pour /_ping (healthcheck). Bibliothèque standard seule.
"""
from __future__ import annotations

import contextlib
import http.client
import json
import os
import re
import socket
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler

from .docker import _NOM, API, _ConnexionUnix
from .serveur import DELAI_CONNEXION, DELAI_REQUETE, ENTETES_MAX, LectureBornee, Minuteur, ServeurBorne
from .service import L_ONEOFF, L_PROJET, L_SERVICE, SEMVER, SUFFIXE_ANCIEN, Reglages, cle

CORPS_CREATION_MAX = 1 << 20
REPONSE_MAX = 8 << 20
EMPREINTE = re.compile(r'^sha256:[0-9a-f]{64}\Z')
_ID = r'[A-Za-z0-9][A-Za-z0-9_.-]{0,127}'
R_PING = re.compile(rf'^/{re.escape(API)}/_ping\Z')
R_LISTE = re.compile(rf'^/{re.escape(API)}/containers/json\Z')
R_CONTENEUR = re.compile(rf'^/{re.escape(API)}/containers/(?P<id>{_ID})/json\Z')
R_ACTION = re.compile(rf'^/{re.escape(API)}/containers/(?P<id>{_ID})/(?P<action>start|stop|rename)\Z')
R_SUPPRIMER = re.compile(rf'^/{re.escape(API)}/containers/(?P<id>{_ID})\Z')
R_IMAGE = re.compile(rf'^/{re.escape(API)}/images/(?P<ref>[a-z0-9][a-z0-9._:/@-]{{0,250}})/json\Z')
R_TIRER = re.compile(rf'^/{re.escape(API)}/images/create\Z')
R_CREER = re.compile(rf'^/{re.escape(API)}/containers/create\Z')

# réglages de HostConfig qui donnent des droits : un conteneur recréé ne peut pas en avoir plus que l'existant
SENSIBLES = ('Privileged', 'CapAdd', 'CapDrop', 'Devices', 'DeviceRequests', 'DeviceCgroupRules', 'PidMode',
             'IpcMode', 'UTSMode', 'UsernsMode', 'CgroupnsMode', 'NetworkMode', 'SecurityOpt', 'Binds',
             'VolumesFrom', 'Sysctls', 'Runtime', 'GroupAdd', 'OomKillDisable', 'ReadonlyRootfs', 'Links',
             'Isolation', 'CgroupParent', 'VolumeDriver', 'PortBindings', 'PublishAllPorts', 'ExtraHosts', 'Init',
             'Ulimits', 'Tmpfs', 'Cgroup', 'LogConfig', 'Memory', 'MemorySwap', 'MemoryReservation', 'MemorySwappiness',
             'PidsLimit', 'NanoCpus', 'CpuQuota', 'CpuPeriod', 'CpuShares', 'CpusetCpus', 'CpusetMems', 'OomScoreAdj',
             'ShmSize', 'StorageOpt', 'BlkioWeight', 'KernelMemory', 'KernelMemoryTCP', 'CpuRealtimeRuntime',
             'RestartPolicy', 'AutoRemove', 'BlkioWeightDevice', 'BlkioDeviceReadBps', 'BlkioDeviceWriteBps',
             'BlkioDeviceReadIOps', 'BlkioDeviceWriteIOps', 'CpuCount', 'CpuPercent', 'CpuRealtimePeriod',
             'IOMaximumIOps', 'IOMaximumBandwidth', 'Dns', 'DnsOptions', 'DnsSearch', 'Annotations')
# chemins masqués / en lecture seule de /proc et /sys : absents = valeurs par défaut du moteur (ce que ksocle-maj
# envoie) ; présents, ils doivent être exactement ceux de l'existant (jamais une liste vide qui démasque /proc)
CHEMINS_PROTEGES = ('MaskedPaths', 'ReadonlyPaths')


# ---------------------------------------------------------------- corps de containers/create : lecture stricte
# Le moteur décode le corps avec encoding/json (Go) : noms de champs sans tenir compte de la casse (et de quelques
# replis Unicode), dernière valeur gardée ; Python, lui, distingue « HostConfig » et « hostconfig ». Le corps est donc
# relu strictement — clés en double refusées à tous les niveaux, champs connus de l'API v1.44 seulement, à la casse
# exacte, clés ASCII — puis RÉÉCRIT par json.dumps : le moteur ne reçoit jamais les octets du client.
F = None                                         # feuille : valeur JSON sans objet imbriqué


def _carte(v):
    return ('carte', v)


def _liste(v):
    return ('liste', v)


_POINT = {'IPAMConfig': {'IPv4Address': F, 'IPv6Address': F, 'LinkLocalIPs': F}, 'Links': F, 'MacAddress': F,
          'Aliases': F, 'NetworkID': F, 'EndpointID': F, 'Gateway': F, 'IPAddress': F, 'IPPrefixLen': F,
          'IPv6Gateway': F, 'GlobalIPv6Address': F, 'GlobalIPv6PrefixLen': F, 'DriverOpts': _carte(F)}
_MONTAGE = {'Target': F, 'Source': F, 'Type': F, 'ReadOnly': F, 'Consistency': F,
            'BindOptions': {'Propagation': F, 'NonRecursive': F, 'CreateMountpoint': F, 'ReadOnlyNonRecursive': F,
                            'ReadOnlyForceRecursive': F},
            'VolumeOptions': {'NoCopy': F, 'Labels': _carte(F), 'Subpath': F,
                              'DriverConfig': {'Name': F, 'Options': _carte(F)}},
            'TmpfsOptions': {'SizeBytes': F, 'Mode': F}}
_DEBIT = {'Path': F, 'Rate': F}
_HOST = {k: F for k in (
    'CpuShares', 'Memory', 'CgroupParent', 'BlkioWeight', 'CpuPeriod', 'CpuQuota', 'CpuRealtimePeriod',
    'CpuRealtimeRuntime', 'CpusetCpus', 'CpusetMems', 'DeviceCgroupRules', 'KernelMemoryTCP', 'MemoryReservation',
    'MemorySwap', 'MemorySwappiness', 'NanoCpus', 'OomKillDisable', 'Init', 'PidsLimit', 'CpuCount', 'CpuPercent',
    'IOMaximumIOps', 'IOMaximumBandwidth', 'Binds', 'ContainerIDFile', 'NetworkMode', 'AutoRemove', 'VolumeDriver',
    'VolumesFrom', 'ConsoleSize', 'CapAdd', 'CapDrop', 'CgroupnsMode', 'Dns', 'DnsOptions', 'DnsSearch',
    'ExtraHosts', 'GroupAdd', 'IpcMode', 'Cgroup', 'Links', 'OomScoreAdj', 'PidMode', 'Privileged',
    'PublishAllPorts', 'ReadonlyRootfs', 'SecurityOpt', 'UTSMode', 'UsernsMode', 'ShmSize', 'Runtime',
    'Isolation', 'MaskedPaths', 'ReadonlyPaths', 'KernelMemory')}
_HOST.update({
    'BlkioWeightDevice': _liste({'Path': F, 'Weight': F}), 'BlkioDeviceReadBps': _liste(_DEBIT),
    'BlkioDeviceWriteBps': _liste(_DEBIT), 'BlkioDeviceReadIOps': _liste(_DEBIT),
    'BlkioDeviceWriteIOps': _liste(_DEBIT),
    'Devices': _liste({'PathOnHost': F, 'PathInContainer': F, 'CgroupPermissions': F}),
    'DeviceRequests': _liste({'Driver': F, 'Count': F, 'DeviceIDs': F, 'Capabilities': F, 'Options': _carte(F)}),
    'Ulimits': _liste({'Name': F, 'Soft': F, 'Hard': F}),
    'LogConfig': {'Type': F, 'Config': _carte(F)},
    'PortBindings': _carte(_liste({'HostIp': F, 'HostPort': F})),
    'RestartPolicy': {'Name': F, 'MaximumRetryCount': F},
    'Mounts': _liste(_MONTAGE), 'Annotations': _carte(F), 'StorageOpt': _carte(F), 'Tmpfs': _carte(F),
    'Sysctls': _carte(F)})
SCHEMA_CREATION = {k: F for k in (
    'Hostname', 'Domainname', 'User', 'AttachStdin', 'AttachStdout', 'AttachStderr', 'Tty', 'OpenStdin',
    'StdinOnce', 'Env', 'Cmd', 'ArgsEscaped', 'Image', 'WorkingDir', 'Entrypoint', 'NetworkDisabled', 'MacAddress',
    'OnBuild', 'StopSignal', 'StopTimeout', 'Shell')}
SCHEMA_CREATION.update({
    'ExposedPorts': _carte(_carte(F)), 'Volumes': _carte(_carte(F)), 'Labels': _carte(F),
    'Healthcheck': {'Test': F, 'Interval': F, 'Timeout': F, 'Retries': F, 'StartPeriod': F, 'StartInterval': F},
    'HostConfig': _HOST, 'NetworkingConfig': {'EndpointsConfig': _carte(_POINT)}})


def _sans_double(paires):
    d = {}
    for k, v in paires:
        if k in d:
            raise ValueError(f'clé en double : {k[:60]}')
        d[k] = v
    return d


def _valider(v, schema, chemin='corps'):
    if schema is F:
        if isinstance(v, dict) or (isinstance(v, list) and any(isinstance(x, (dict, list)) for x in v)):
            raise ValueError(f'{chemin} : objet inattendu')
        return
    if isinstance(schema, tuple):
        genre, sous = schema
        if v is None:
            return
        if genre == 'liste':
            if not isinstance(v, list):
                raise ValueError(f'{chemin} : liste attendue')
            for i, x in enumerate(v):
                _valider(x, sous, f'{chemin}[{i}]')
        else:
            if not isinstance(v, dict):
                raise ValueError(f'{chemin} : objet attendu')
            for k, x in v.items():
                if not k.isascii():
                    raise ValueError(f'{chemin} : clé non ASCII')
                _valider(x, sous, f'{chemin}.{k[:40]}')
        return
    if v is None:
        return
    if not isinstance(v, dict):
        raise ValueError(f'{chemin} : objet attendu')  # noqa: TRY004 - refus de contenu, ValueError voulue
    for k, x in v.items():
        if k not in schema:
            raise ValueError(f'{chemin} : champ refusé « {k[:60]} » (champs connus de l\'API, casse exacte)')
        _valider(x, schema[k], f'{chemin}.{k}')


def lire_creation(corps: bytes) -> dict:
    """Corps de containers/create lu strictement (voir plus haut) ; ValueError sinon."""
    c = json.loads(corps, object_pairs_hook=_sans_double)
    if not isinstance(c, dict):
        raise ValueError('objet attendu')  # noqa: TRY004 - refus de contenu, ValueError voulue
    _valider(c, SCHEMA_CREATION)
    return c


class Cible(str):
    """Chemin à envoyer au moteur, avec le corps réécrit (création) à envoyer à la place des octets reçus."""
    corps: bytes | None = None


class Refus(Exception):
    def __init__(self, code: int, message: str):
        super().__init__(message)
        self.code = code


def _vide(v):
    return None if v in (None, [], {}, '', False) else v


def _requete(qs: str, permis: dict) -> dict:
    """Requête : clés connues seulement, une seule valeur chacune, valeur au format attendu."""
    try:
        paires = urllib.parse.parse_qsl(qs, keep_blank_values=True, strict_parsing=bool(qs), max_num_fields=8)
    except ValueError:
        raise Refus(403, 'requête illisible') from None
    d: dict = {}
    for k, v in paires:
        if k not in permis or k in d:
            raise Refus(403, f'paramètre refusé : {k}')
        if not permis[k](v):
            raise Refus(403, f'valeur refusée pour {k}')
        d[k] = v
    return d


class Filtre:
    """Règles du proxy ; `amont` = connexion au moteur Docker (fabrique, pour les essais)."""

    def __init__(self, reglages: Reglages, amont):
        self.r = reglages
        self.amont = amont

    # ------------------------------------------------------------------ appels au moteur pour décider
    def _moteur(self, methode: str, chemin: str, corps: bytes | None = None, delai: float = 30.0):
        c = self.amont(delai)
        try:
            c.request(methode, chemin, body=corps, headers={'Content-Type': 'application/json'} if corps else {})
            r = c.getresponse()
            return r.status, r.read(REPONSE_MAX)
        finally:
            c.close()

    def _du_projet(self, labels: dict) -> bool:
        return (labels.get(L_PROJET) == self.r.projet and labels.get(L_SERVICE) in self.r.services
                and str(labels.get(L_ONEOFF, '')).lower() != 'true')

    def conteneur_permis(self, ident: str) -> dict:
        st, brut = self._moteur('GET', f'/{API}/containers/{ident}/json')
        if st == 404:
            raise Refus(404, f'conteneur {ident} absent')
        if st != 200:
            raise Refus(502, f'inspection de {ident} : HTTP {st}')
        try:
            i = json.loads(brut)
            lab = (i.get('Config') or {}).get('Labels') or {}
        except (ValueError, AttributeError):
            raise Refus(502, 'inspection illisible') from None
        if not self._du_projet(lab):
            raise Refus(403, f'conteneur {ident} hors du projet {self.r.projet}')
        if not re.fullmatch(r'[0-9a-f]{64}', str(i.get('Id') or '')):
            raise Refus(502, 'identifiant de conteneur illisible')
        return i

    def _existants(self, service: str) -> list[dict]:
        f = json.dumps({'label': [f'{L_PROJET}={self.r.projet}', f'{L_SERVICE}={service}']})
        st, brut = self._moteur('GET', f'/{API}/containers/json?' + urllib.parse.urlencode({'all': '1', 'filters': f}))
        if st != 200:
            raise Refus(502, f'liste des conteneurs : HTTP {st}')
        out = []
        for c in json.loads(brut) or []:
            if self._du_projet(c.get('Labels') or {}):
                st, b = self._moteur('GET', f'/{API}/containers/{c["Id"]}/json')
                if st == 200:
                    out.append(json.loads(b))
        return out

    def _inspecter_image(self, ref: str) -> dict:
        st, brut = self._moteur('GET', f'/{API}/images/{ref}/json')
        if st != 200:
            raise Refus(404 if st == 404 else 502, f'image {ref} : HTTP {st}')
        i = json.loads(brut)
        if not isinstance(i, dict):
            raise Refus(502, 'inspection illisible')
        return i

    def _image_du_depot(self, ref: str) -> bool:
        """Image désignée par son identifiant : admise seulement si un de ses tags ou empreintes est du dépôt."""
        i = self._inspecter_image(ref)
        noms = list(i.get('RepoTags') or []) + list(i.get('RepoDigests') or [])
        return any(isinstance(n, str) and n.startswith((self.r.depot + ':', self.r.depot + '@'))
                   for n in noms)

    def _ref_depot(self, ref: str) -> bool:
        if EMPREINTE.match(ref):
            return True
        if ref.startswith(self.r.depot + '@'):
            return bool(EMPREINTE.match(ref[len(self.r.depot) + 1:]))
        if ref.startswith(self.r.depot + ':'):
            return bool(SEMVER.match(ref[len(self.r.depot) + 1:]))
        return False

    # ------------------------------------------------------------------ règles
    def decider(self, methode: str, chemin: str, qs: str, corps: bytes | None, client_local: bool = False) -> str:
        """Rend le chemin (avec requête) à envoyer au moteur, ou lève Refus. Les réponses de liste sont refiltrées
        par `refiltrer`."""
        if client_local and not (methode == 'GET' and R_PING.match(chemin)):
            raise Refus(403, 'client local : /_ping seulement')
        if methode == 'GET':
            if R_PING.match(chemin):
                _requete(qs, {})
                return chemin
            if R_LISTE.match(chemin):
                attendu = {'label': [f'{L_PROJET}={self.r.projet}']}
                q = _requete(qs, {'all': lambda v: v in ('0', '1', 'true', 'false'),
                                  'filters': lambda v: _json(v) == attendu})
                if 'filters' not in q:
                    raise Refus(403, 'filtre du projet obligatoire')
                return chemin + '?' + urllib.parse.urlencode(q)
            m = R_CONTENEUR.match(chemin)
            if m:
                _requete(qs, {})
                i = self.conteneur_permis(m['id'])
                return f'/{API}/containers/{i["Id"]}/json'
            m = R_IMAGE.match(chemin)
            if m:
                _requete(qs, {})
                if not self._ref_depot(m['ref']):
                    raise Refus(403, f'image hors du dépôt {self.r.depot}')
                if EMPREINTE.match(m['ref']) and not self._image_du_depot(m['ref']):
                    raise Refus(403, f'image {m["ref"]} hors du dépôt {self.r.depot}')
                return chemin
        elif methode == 'POST':
            if R_TIRER.match(chemin):
                q = _requete(qs, {'fromImage': lambda v: v == self.r.depot, 'tag': lambda v: bool(SEMVER.match(v))})
                if set(q) != {'fromImage', 'tag'} or corps:
                    raise Refus(403, 'téléchargement : fromImage=<dépôt>&tag=<X.Y.Z> seulement')
                return chemin + '?' + urllib.parse.urlencode(q)
            if R_CREER.match(chemin):
                q = _requete(qs, {'name': lambda v: bool(_NOM.match(v)) and not v.endswith(SUFFIXE_ANCIEN)})
                if 'name' not in q:
                    raise Refus(403, 'nom du conteneur obligatoire')
                c = self._controler_creation(q['name'], corps)
                cible = Cible(chemin + '?' + urllib.parse.urlencode(q))
                cible.corps = json.dumps(c, separators=(',', ':')).encode()
                return cible
            m = R_ACTION.match(chemin)
            if m:
                i = self.conteneur_permis(m['id'])
                chemin = f'/{API}/containers/{i["Id"]}/{m["action"]}'          # Id contrôlé, pas le nom reçu
                if corps:
                    raise Refus(403, 'corps refusé')
                if m['action'] == 'start':
                    _requete(qs, {})
                    return chemin
                if m['action'] == 'stop':
                    q = _requete(qs, {'t': lambda v: v.isdigit() and int(v) <= 600})
                    return chemin + ('?' + urllib.parse.urlencode(q) if q else '')
                base = (i.get('Name') or '').lstrip('/')
                base = base.removesuffix(SUFFIXE_ANCIEN)
                q = _requete(qs, {'name': lambda v: v in (base, base + SUFFIXE_ANCIEN)})
                if 'name' not in q:
                    raise Refus(403, 'nouveau nom obligatoire')
                return chemin + '?' + urllib.parse.urlencode(q)
        elif methode == 'DELETE':
            m = R_SUPPRIMER.match(chemin)
            if m:
                q = _requete(qs, {'force': lambda v: v in ('1', 'true')})
                if corps:
                    raise Refus(403, 'corps refusé')
                i = self.conteneur_permis(m['id'])
                chemin = f'/{API}/containers/{i["Id"]}'
                return chemin + ('?' + urllib.parse.urlencode(q) if q else '')
        raise Refus(403, f'{methode} {chemin} : route refusée par le proxy')

    def _controler_creation(self, nom: str, corps: bytes | None) -> None:
        if not corps or len(corps) > CORPS_CREATION_MAX:
            raise Refus(403, 'corps de création absent ou trop grand')
        try:
            c = lire_creation(corps)
        except (ValueError, RecursionError) as e:
            raise Refus(403, f'corps de création refusé : {e}'[:300]) from None
        img = c.get('Image')
        if not isinstance(img, str) or not img.startswith(self.r.depot + ':') or not SEMVER.match(img.split(':')[-1]):
            raise Refus(403, f'image hors du dépôt {self.r.depot} ou version illisible')
        lab = c.get('Labels') or {}
        if not isinstance(lab, dict) or not self._du_projet(lab):
            raise Refus(403, 'étiquettes du projet et du service obligatoires')
        existants = [e for e in self._existants(lab[L_SERVICE])
                     if (e.get('Name') or '').lstrip('/') in (nom, nom + SUFFIXE_ANCIEN)]
        if not existants:
            raise Refus(403, f'aucun conteneur existant du service {lab[L_SERVICE]} nommé {nom} : création refusée')
        # jamais une version plus ancienne (ou égale) que celle qui tourne : le retour arrière ne crée rien
        cible = cle(img.split(':')[-1])
        for e in existants:
            v = str(((e.get('Config') or {}).get('Labels') or {}).get('org.opencontainers.image.version') or '')
            if SEMVER.fullmatch(v) and cible <= cle(v):
                raise Refus(403, f'version {img.split(":")[-1]} pas plus récente que {v} : création refusée')
        hc = c.get('HostConfig') or {}
        if not isinstance(hc, dict):
            raise Refus(403, 'HostConfig illisible')
        def user_image(e):
            try:
                return str((self._inspecter_image(e.get('Image') or '').get('Config') or {}).get('User') or '')
            except Refus:
                return None
        if not any(self._equivalent(hc, c, e, user_image(e)) for e in existants):
            raise Refus(403, 'réglages sensibles différents du conteneur existant : création refusée')
        return c

    @staticmethod
    def _equivalent(hc: dict, corps: dict, existant: dict, user_image: str | None = None) -> bool:
        ehc = existant.get('HostConfig') or {}
        for k in SENSIBLES:
            if _vide(hc.get(k)) != _vide(ehc.get(k)):
                return False
        for k in CHEMINS_PROTEGES:
            if k in hc and hc[k] != ehc.get(k):
                return False
        if str(hc.get('NetworkMode') or '') in ('host',) and str(ehc.get('NetworkMode') or '') != 'host':
            return False
        # montages : chaque montage demandé existe déjà sur le conteneur (même type, cible, source, lecture seule) ;
        # un volume anonyme de l'existant peut être repris par son nom réel
        # volumes anonymes = montages de premier niveau absents de HostConfig (Binds, Mounts) ; lecture seule reprise
        declares = {str(b).split(':')[1] for b in ehc.get('Binds') or [] if len(str(b).split(':')) >= 2}
        declares |= {m.get('Target') for m in ehc.get('Mounts') or []}
        noms_reels = {m.get('Destination'): m.get('Name') for m in existant.get('Mounts') or []
                      if m.get('Type') == 'volume'}
        permis = set()
        for m in ehc.get('Mounts') or []:
            src = m.get('Source') or noms_reels.get(m.get('Target')) or ''
            permis.add((m.get('Type'), m.get('Target'), src, bool(m.get('ReadOnly'))))
        for m in existant.get('Mounts') or []:
            if m.get('Type') == 'volume' and m.get('Destination') not in declares and m.get('Name'):
                permis.add(('volume', m['Destination'], m['Name'], not m.get('RW', True)))
        for m in hc.get('Mounts') or []:
            if not isinstance(m, dict):
                return False
            if (m.get('Type'), m.get('Target'), m.get('Source') or '', bool(m.get('ReadOnly'))) not in permis:
                return False
            options = m.get('BindOptions') or m.get('VolumeOptions') or m.get('TmpfsOptions')
            if options and m != next((x for x in ehc.get('Mounts') or [] if x.get('Target') == m.get('Target')), None):
                return False
        # réseaux : seulement ceux de l'existant
        reseaux = (existant.get('NetworkSettings') or {}).get('Networks') or {}
        demandes = (corps.get('NetworkingConfig') or {}).get('EndpointsConfig') or {}
        if not set(demandes) <= set(reseaux):
            return False
        for n, point in demandes.items():
            ex = reseaux[n] or {}
            point = point or {}
            # alias : ceux que le conteneur avait (jamais le nom DNS d'un autre service) ; adresses : les mêmes
            if not set(point.get('Aliases') or []) <= set(ex.get('Aliases') or []):
                return False
            for k in ('IPAMConfig', 'MacAddress', 'IPAddress', 'GlobalIPv6Address', 'Links', 'DriverOpts'):
                if _vide(point.get(k)) not in (None, _vide(ex.get(k))):
                    return False
        # commande : celle du compose (gardée) ou celle de la nouvelle image (absente du corps), jamais une autre
        ecfg = existant.get('Config') or {}
        # étiquettes : celles de l'existant (hors étiquettes d'image et image compose) ; jamais une étiquette lue par
        # un outil de l'hôte (reverse-proxy, orchestrateur) ajoutée ou changée
        elab = ecfg.get('Labels') or {}
        for k, v in (corps.get('Labels') or {}).items():
            if k.startswith('org.opencontainers.') or k == 'com.docker.compose.image':
                continue
            if elab.get(k) != v:
                return False
        for k in ('Cmd', 'Entrypoint', 'MacAddress'):
            if corps.get(k) not in (None, ecfg.get(k)):
                return False
        # utilisateur : imposé par le compose (différent de celui de l'image) = exactement le même ; sinon absent
        # (utilisateur de la nouvelle image du même dépôt) ou identique ; jamais root si l'existant ne l'était pas
        u, eu = str(corps.get('User') or ''), str(ecfg.get('User') or '')
        if user_image is None or eu != user_image:
            if u != eu:
                return False
        elif u and u != eu:
            return False
        return not (_root(u) and not _root(eu))

    def refiltrer(self, chemin: str, brut: bytes) -> bytes:
        if R_LISTE.match(chemin.split('?')[0]):
            try:
                liste = json.loads(brut)
            except ValueError:
                return b'[]'
            return json.dumps([c for c in liste if isinstance(c, dict)
                               and (c.get('Labels') or {}).get(L_PROJET) == self.r.projet]).encode()
        return brut


def _root(user: str) -> bool:
    """Utilisateur ou groupe root : « root », « 0 », « 0000 », « 1000:0 »…"""
    for partie in str(user or '').split(':')[:2]:
        p = partie.strip()
        if p == 'root' or (p.isdigit() and int(p) == 0):
            return True
    return False


def _json(v: str):
    try:
        return json.loads(v)
    except ValueError:
        return None


class Clients:
    """Adresses admises : celles du nom du service ksocle-maj, résolues au plus toutes les 30 s."""

    def __init__(self, nom: str, ttl: float = 30.0, resoudre=socket.gethostbyname_ex):
        self.nom, self.ttl, self.resoudre = nom, ttl, resoudre
        self._ips: set = set()
        self._quand = 0.0

    def admis(self, ip: str) -> bool:
        if not self.nom:
            return False                      # nom du client absent (compose mal recopié) : personne
        if time.monotonic() - self._quand > self.ttl:
            try:
                self._ips = set(self.resoudre(self.nom)[2])
            except OSError:
                self._ips = set()
            self._quand = time.monotonic()
        return ip in self._ips


def fabriquer(filtre: Filtre, clients: Clients, locaux: tuple = ('127.0.0.1', '::1')):
    class Gestion(BaseHTTPRequestHandler):
        server_version = 'ksocle-maj-proxy'
        sys_version = ''
        timeout = DELAI_CONNEXION

        def setup(self):
            super().setup()
            self.minuteur = Minuteur(self.connection, DELAI_REQUETE)
            self.rfile = LectureBornee(self.rfile, ENTETES_MAX + CORPS_CREATION_MAX)

        def finish(self):
            self.minuteur.arreter()
            super().finish()

        def handle_one_request(self):
            try:
                super().handle_one_request()
            except ConnectionAbortedError:
                self.close_connection = True

        def log_message(self, fmt, *args):
            code = args[1] if len(args) > 1 and fmt.startswith('"%s" %s') else ''
            print(f'ksocle-maj-proxy: {getattr(self, "command", "") or "-"} '
                  f'{(getattr(self, "path", "") or "").split("?")[0][:200]} {code}', flush=True)

        def _refus(self, code: int, message: str) -> None:
            d = json.dumps({'message': message}, ensure_ascii=False).encode()
            self.send_response(code)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(d)))
            self.end_headers()
            self.wfile.write(d)
            print(f'ksocle-maj-proxy: refus {code} : {message}', flush=True)

        def _traiter(self):
            ip = self.client_address[0]
            local = ip in locaux
            if not local and not clients.admis(ip):
                return self._refus(403, f'client {ip} refusé')
            if self.headers.get('Transfer-Encoding'):
                return self._refus(403, 'corps découpé refusé (Content-Length attendu)')
            try:
                n = int(self.headers.get('Content-Length') or '0')
            except ValueError:
                return self._refus(400, 'Content-Length illisible')
            if n < 0 or n > CORPS_CREATION_MAX:
                return self._refus(413, 'corps trop grand')
            corps = self.rfile.read(n) if n else None
            self.minuteur.arreter()           # requête lue : le relais (téléchargement d'image) peut durer
            u = urllib.parse.urlsplit(self.path)
            if u.scheme or u.netloc or u.fragment:
                return self._refus(403, 'adresse refusée')
            try:
                cible = filtre.decider(self.command, u.path, u.query, corps, client_local=local)
            except Refus as e:
                return self._refus(e.code, str(e))
            except (OSError, http.client.HTTPException, ValueError, KeyError, TypeError, AttributeError,
                    RecursionError) as e:
                return self._refus(502, f'moteur Docker : {e!r}'[:300])
            self._relayer(cible, getattr(cible, 'corps', None) if isinstance(cible, Cible) else corps)

        def _relayer(self, cible: str, corps: bytes | None):
            tirage = cible.startswith(f'/{API}/images/create')
            c = filtre.amont(900.0 if tirage else 120.0)
            try:
                c.request(self.command, cible, body=corps,
                          headers={'Content-Type': 'application/json'} if corps else {})
                r = c.getresponse()
                self.send_response(r.status)
                self.send_header('Content-Type', r.getheader('Content-Type') or 'application/json')
                self.send_header('Connection', 'close')
                if tirage:
                    self.end_headers()      # flux de progression relayé tel quel, sans le garder en mémoire
                    while True:
                        bloc = r.read1(65536) if hasattr(r, 'read1') else r.read(65536)
                        if not bloc:
                            break
                        self.wfile.write(bloc)
                else:
                    brut = filtre.refiltrer(cible, r.read(REPONSE_MAX))
                    self.send_header('Content-Length', str(len(brut)))
                    self.end_headers()
                    self.wfile.write(brut)
            except (OSError, http.client.HTTPException) as e:
                with contextlib.suppress(OSError):
                    self._refus(502, f'moteur Docker injoignable : {e}')
            finally:
                c.close()
            self.close_connection = True

        do_GET = do_POST = do_DELETE = _traiter

        def do_PUT(self):
            self._refus(403, 'méthode refusée par le proxy')

        do_PATCH = do_HEAD = do_OPTIONS = do_PUT

    return Gestion


def servir(filtre: Filtre, clients: Clients, hote: str = '0.0.0.0', port: int = 2375,
           locaux: tuple = ('127.0.0.1', '::1')) -> ServeurBorne:
    return ServeurBorne((hote, port), fabriquer(filtre, clients, locaux), 16)


def main(reglages: Reglages, env=os.environ) -> int:
    socket_docker = env.get('KSOCLE_MAJ_SOCKET_INTERNE', '/var/run/docker.sock')
    port = int(env.get('KSOCLE_MAJ_PROXY_PORT', '2375'))
    client = env.get('KSOCLE_MAJ_PROXY_CLIENT', 'ksocle-maj').strip()
    if not client:
        print('ksocle-maj-proxy: KSOCLE_MAJ_PROXY_CLIENT vide : refus de démarrer (tout client serait admis)', flush=True)
        return 2
    filtre = Filtre(reglages, lambda t: _ConnexionUnix(socket_docker, t))
    srv = servir(filtre, Clients(client), port=port)
    print(f'ksocle-maj-proxy: prêt (projet {reglages.projet}, dépôt {reglages.depot}, '
          f'services {", ".join(reglages.services)})', flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


def sante(port: int) -> int:
    c = http.client.HTTPConnection('127.0.0.1', port, timeout=4)
    try:
        c.request('GET', f'/{API}/_ping')
        return 0 if c.getresponse().status == 200 else 1
    except (OSError, http.client.HTTPException):
        return 1
    finally:
        c.close()


