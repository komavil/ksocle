# SPDX-License-Identifier: AGPL-3.0-or-later
"""Client minimal de l'API Docker Engine (version figée v1.44, Docker Engine 25 et suivants).

Seules les routes nécessaires à la mise à jour sont écrites ici, et ce sont les seules que le proxy de socket laisse
passer (liste blanche par méthode et chemin, voir docker-compose des applis) : liste et inspection des conteneurs,
inspection d'image, téléchargement d'image, création / démarrage / arrêt / renommage / suppression de conteneur.
Ni exec, ni build, ni volumes, ni réseaux, ni plugins, ni swarm.

Adresse : `tcp://<hôte>:<port>` (proxy, cas normal) ou `unix:///chemin/docker.sock` (essais seulement).
"""
from __future__ import annotations

import http.client
import json
import re
import socket
import urllib.parse

API = 'v1.44'
LIGNE_MAX = 64 << 10                     # ligne de progression du téléchargement
_NOM = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\Z')          # identifiant ou nom de conteneur
_REF_IMAGE = re.compile(r'^[a-z0-9][a-z0-9._-]*(:[0-9]{1,5})?(/[a-z0-9][a-z0-9._-]*)+(:[A-Za-z0-9_][A-Za-z0-9_.-]{0,127})?\Z'
                        r'|^sha256:[0-9a-f]{64}\Z')


class ErreurDocker(Exception):
    def __init__(self, message: str, code: int = 0):
        super().__init__(message)
        self.code = code


class _ConnexionUnix(http.client.HTTPConnection):
    def __init__(self, chemin: str, timeout: float):
        super().__init__('localhost', timeout=timeout)
        self._chemin = chemin

    def connect(self):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(self.timeout)
        s.connect(self._chemin)
        self.sock = s


def _nom(v: str) -> str:
    if not isinstance(v, str) or not _NOM.match(v):
        raise ErreurDocker(f'nom de conteneur refusé : {v!r}')
    return v


def _ref(v: str) -> str:
    if not isinstance(v, str) or not _REF_IMAGE.match(v):
        raise ErreurDocker(f'référence d\'image refusée : {v!r}')
    return v


class Docker:
    def __init__(self, adresse: str, delai: float = 30.0, delai_tirage: float = 900.0):
        u = urllib.parse.urlsplit(adresse or '')
        if u.scheme == 'tcp' and u.hostname and u.port:
            self._fabrique = lambda t: http.client.HTTPConnection(u.hostname, u.port, timeout=t)
        elif u.scheme == 'unix' and u.path.startswith('/'):
            self._fabrique = lambda t: _ConnexionUnix(u.path, t)
        else:
            raise ErreurDocker(f'adresse Docker refusée (tcp://hôte:port ou unix:///chemin) : {adresse!r}')
        self.delai = delai
        self.delai_tirage = delai_tirage

    # ------------------------------------------------------------------ transport
    def _appel(self, methode: str, chemin: str, requete: dict | None = None, corps=None,
               delai: float | None = None, flux: bool = False):
        url = f'/{API}{chemin}'
        if requete:
            url += '?' + urllib.parse.urlencode(requete)
        donnees = json.dumps(corps).encode() if corps is not None else None
        entetes = {'Content-Type': 'application/json'} if donnees is not None else {}
        c = self._fabrique(delai or self.delai)
        try:
            c.request(methode, url, body=donnees, headers=entetes)
            r = c.getresponse()
            brut = r.read(8 << 20)                     # inspections : quelques Kio ; borne mémoire
        except (OSError, http.client.HTTPException) as e:
            raise ErreurDocker(f'moteur Docker injoignable : {e}') from None
        finally:
            c.close()
        if r.status >= 400:
            try:
                j = json.loads(brut)
                msg = str(j.get('message') or '')[:300] if isinstance(j, dict) else ''
            except ValueError:
                msg = brut[:300].decode('utf-8', 'replace')
            raise ErreurDocker(f'{methode} {chemin} : HTTP {r.status} {msg}'.strip(), r.status)
        if flux:
            return brut
        if not brut:
            return None
        try:
            return json.loads(brut)
        except ValueError:
            raise ErreurDocker(f'{methode} {chemin} : réponse illisible') from None

    # ------------------------------------------------------------------ routes
    def ping(self) -> bool:
        self._appel('GET', '/_ping', flux=True)
        return True

    def conteneurs(self, projet: str) -> list[dict]:
        filtres = json.dumps({'label': [f'com.docker.compose.project={projet}']})
        return self._appel('GET', '/containers/json', {'all': '1', 'filters': filtres}) or []

    def conteneur(self, ident: str) -> dict:
        return self._appel('GET', f'/containers/{_nom(ident)}/json')

    def image(self, ref: str) -> dict:
        return self._appel('GET', f'/images/{_ref(ref)}/json')

    def tirer(self, depot: str, etiquette: str) -> None:
        """Télécharge depot:etiquette. La réponse est un flux de lignes JSON lu ligne à ligne (mémoire bornée,
        jamais gardé en entier) : une ligne « error » = échec."""
        _ref(f'{depot}:{etiquette}')
        url = f'/{API}/images/create?' + urllib.parse.urlencode({'fromImage': depot, 'tag': etiquette})
        c = self._fabrique(self.delai_tirage)
        try:
            c.request('POST', url)
            r = c.getresponse()
            if r.status >= 400:
                brut = r.read(64 << 10)
                raise ErreurDocker(f'téléchargement de {depot}:{etiquette} : HTTP {r.status} '
                                   f'{brut[:300].decode("utf-8", "replace")}'.strip(), r.status)
            while True:
                ligne = r.readline(LIGNE_MAX + 1)
                if not ligne:
                    break
                if len(ligne) > LIGNE_MAX:
                    raise ErreurDocker(f'téléchargement de {depot}:{etiquette} : ligne de progression trop longue')
                try:
                    j = json.loads(ligne)
                except ValueError:
                    continue
                if isinstance(j, dict) and (j.get('error') or j.get('errorDetail')):
                    err = str(j.get('error') or j.get('errorDetail'))[:300]
                    raise ErreurDocker(f'téléchargement de {depot}:{etiquette} : {err}')
        except (OSError, http.client.HTTPException) as e:
            raise ErreurDocker(f'moteur Docker injoignable : {e}') from None
        finally:
            c.close()

    def creer(self, nom: str, corps: dict) -> str:
        r = self._appel('POST', '/containers/create', {'name': _nom(nom)}, corps)
        return r['Id']

    def demarrer(self, ident: str) -> None:
        self._appel('POST', f'/containers/{_nom(ident)}/start', flux=True)

    def arreter(self, ident: str, delai: int = 30) -> None:
        # 304 (déjà arrêté) n'est pas une erreur
        self._appel('POST', f'/containers/{_nom(ident)}/stop', {'t': str(int(delai))}, delai=delai + 30, flux=True)

    def renommer(self, ident: str, nom: str) -> None:
        self._appel('POST', f'/containers/{_nom(ident)}/rename', {'name': _nom(nom)}, flux=True)

    def supprimer(self, ident: str) -> None:
        """Supprime le conteneur seul : jamais ses volumes (pas de v=1)."""
        self._appel('DELETE', f'/containers/{_nom(ident)}', {'force': '1'}, flux=True)
