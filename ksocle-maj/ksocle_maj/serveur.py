# SPDX-License-Identifier: AGPL-3.0-or-later
"""Serveur HTTP interne de ksocle-maj (réseau Compose interne, aucun port publié).

  GET  /v1/sante   public : {"ok": true, "version"} (HEALTHCHECK de l'image)
  GET  /v1/etat    jeton  : configuration, conteneurs visés (version, santé), dernière mise à jour et son journal
  POST /v1/maj     jeton  : {"version": "X.Y.Z", "empreinte": "sha256:…"} → 202 (mise à jour lancée) | 409 | 422

Robustesse : délai de 10 s par connexion, 8 connexions à la fois au plus (503 au-delà), 16 Kio d'en-têtes au plus :
un voisin du réseau interne ne peut ni épuiser la mémoire ni les fils du service.

Jeton : `Authorization: Bearer <jeton>`. Le jeton est tiré au démarrage (32 octets aléatoires) et écrit dans un
fichier du volume partagé avec l'appli (lecture seule pour elle) : jamais dans une variable d'environnement, jamais
dans le compose, nouveau à chaque démarrage. Comparaison à temps constant ; 5 jetons faux en 60 s → 429 pendant 60 s.
"""
from __future__ import annotations

import contextlib
import hmac
import json
import os
import secrets
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import __version__
from .docker import ErreurDocker
from .service import Majeur, Refus

CORPS_MAX = 4096
ECHECS_MAX = 5
FENETRE = 60.0
DELAI_CONNEXION = 10.0
DELAI_REQUETE = 30.0                # requête entière (ligne, en-têtes, corps) : au-delà, connexion coupée
CONNEXIONS_MAX = 8
ENTETES_MAX = 16 << 10


class LectureBornee:
    """Enveloppe de rfile : au plus `n` octets lus sur la connexion (ligne de requête + en-têtes + corps)."""

    def __init__(self, f, n: int):
        self.f = f
        self.reste = n

    def _borne(self, taille: int) -> int:
        if self.reste <= 0:
            raise ConnectionAbortedError('requête trop grande')
        return self.reste if taille is None or taille < 0 else min(taille, self.reste)

    def readline(self, taille: int = -1) -> bytes:
        d = self.f.readline(self._borne(taille))
        self.reste -= len(d)
        return d

    def read(self, taille: int = -1) -> bytes:
        d = self.f.read(self._borne(taille))
        self.reste -= len(d)
        return d

    def __getattr__(self, nom):
        return getattr(self.f, nom)


class Minuteur:
    """Coupe la connexion si la requête n'est pas lue en entier à temps : le délai de connexion compte par lecture,
    un client qui envoie un octet toutes les 9 s garderait sinon une place pendant des heures."""

    def __init__(self, sock, delai: float):
        self._t = threading.Timer(delai, self._couper, (sock,))
        self._t.daemon = True
        self._t.start()

    @staticmethod
    def _couper(sock):
        with contextlib.suppress(OSError):
            sock.shutdown(2)

    def arreter(self):
        self._t.cancel()


class ServeurBorne(ThreadingHTTPServer):
    """Serveur à fils bornés : au-delà de `CONNEXIONS_MAX` connexions, réponse 503 immédiate et fermeture."""
    daemon_threads = True

    def __init__(self, adresse, gestion, connexions: int = CONNEXIONS_MAX):
        super().__init__(adresse, gestion)
        self._places = threading.BoundedSemaphore(connexions)

    def process_request(self, requete, adresse):
        if not self._places.acquire(blocking=False):
            with contextlib.suppress(OSError):
                requete.sendall(b'HTTP/1.0 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n')
            self.shutdown_request(requete)
            return
        try:
            super().process_request(requete, adresse)
        except BaseException:
            self._places.release()
            raise

    def process_request_thread(self, requete, adresse):
        try:
            super().process_request_thread(requete, adresse)
        finally:
            self._places.release()


def ecrire_jeton(chemin: str) -> str:
    """Nouveau jeton, écrit de façon atomique (fichier 0444 : lu par l'appli, non modifiable par elle)."""
    jeton = secrets.token_urlsafe(32)
    dossier = os.path.dirname(chemin) or '.'
    # nom tiré au hasard et création exclusive : un reste d'un démarrage coupé (fichier 0444) ne bloque jamais
    tmp = os.path.join(dossier, f'.jeton.{secrets.token_hex(8)}')
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, jeton.encode())
    finally:
        os.close(fd)
    os.chmod(tmp, 0o444)
    os.replace(tmp, chemin)
    return jeton


def effacer_jeton(chemin: str) -> None:
    """À l'arrêt du service : plus de jeton valable dans le volume (l'appli ne l'envoie plus à personne)."""
    with contextlib.suppress(FileNotFoundError):
        os.unlink(chemin)


class Garde:
    """Limite des jetons faux (par service : un seul client légitime, l'appli)."""

    def __init__(self, horloge=time.monotonic):
        self.horloge = horloge
        self.echecs: list[float] = []
        self.bloque_jusqua = 0.0
        self._v = threading.Lock()

    def bloque(self) -> bool:
        with self._v:
            return self.horloge() < self.bloque_jusqua

    def echec(self) -> None:
        with self._v:
            t = self.horloge()
            self.echecs = [x for x in self.echecs if t - x < FENETRE] + [t]
            if len(self.echecs) >= ECHECS_MAX:
                self.bloque_jusqua = t + FENETRE
                self.echecs = []


def fabriquer(majeur: Majeur, jeton: str, garde: Garde | None = None):
    garde = garde or Garde()
    attendu = jeton.encode()

    class Gestion(BaseHTTPRequestHandler):
        server_version = 'ksocle-maj'
        sys_version = ''
        timeout = DELAI_CONNEXION

        def setup(self):
            super().setup()
            self.minuteur = Minuteur(self.connection, DELAI_REQUETE)
            self.rfile = LectureBornee(self.rfile, ENTETES_MAX + CORPS_MAX)

        def finish(self):
            self.minuteur.arreter()
            super().finish()

        def handle_one_request(self):
            try:
                super().handle_one_request()
            except ConnectionAbortedError:
                self.close_connection = True

        def log_message(self, fmt, *args):            # journal sans en-têtes (jeton jamais écrit)
            code = args[1] if len(args) > 1 and fmt.startswith('"%s" %s') else ''
            print(f'ksocle-maj: {getattr(self, "command", "") or "-"} '
                  f'{(getattr(self, "path", "") or "").split("?")[0][:200]} {code}', flush=True)

        def _rendre(self, code: int, corps: dict) -> None:
            d = json.dumps(corps, ensure_ascii=False).encode()
            self.send_response(code)
            self.send_header('Content-Type', 'application/json; charset=utf-8')
            self.send_header('Content-Length', str(len(d)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(d)

        def _autorise(self) -> bool:
            if garde.bloque():
                self._rendre(429, {'erreur': 'trop de jetons refusés, réessayer dans une minute'})
                return False
            v = self.headers.get('Authorization') or ''
            donne = v[7:].strip().encode() if v[:7].lower() == 'bearer ' else b''
            if not donne or not hmac.compare_digest(donne, attendu):
                garde.echec()
                self._rendre(401, {'erreur': 'jeton absent ou faux'})
                return False
            return True

        def do_GET(self):
            chemin = self.path.split('?', 1)[0]
            if chemin == '/v1/sante':
                return self._rendre(200, {'ok': True, 'version': __version__})
            if chemin == '/v1/etat':
                if not self._autorise():
                    return
                try:
                    inv = majeur.inventaire()
                except ErreurDocker as e:
                    inv = {'erreur': str(e)[:300]}
                return self._rendre(200, {'version': __version__, **inv, 'maj': majeur.etat.vers_dict()})
            self._rendre(404, {'erreur': 'route inconnue'})

        def do_POST(self):
            chemin = self.path.split('?', 1)[0]
            if chemin != '/v1/maj':
                return self._rendre(404, {'erreur': 'route inconnue'})
            if not self._autorise():
                return
            try:
                n = int(self.headers.get('Content-Length') or '0')
            except ValueError:
                n = -1
            if n <= 0 or n > CORPS_MAX:
                return self._rendre(413 if n > CORPS_MAX else 400, {'erreur': 'corps JSON de 4 Kio au plus attendu'})
            if (self.headers.get('Content-Type') or '').split(';')[0].strip() != 'application/json':
                return self._rendre(415, {'erreur': 'application/json attendu'})
            try:
                c = json.loads(self.rfile.read(n))
            except ValueError:
                return self._rendre(400, {'erreur': 'JSON illisible'})
            if not isinstance(c, dict) or set(c) - {'version', 'empreinte'} or not isinstance(c.get('version'), str):
                return self._rendre(422, {'erreur': 'champs attendus : version, empreinte'})
            try:
                return self._rendre(202, majeur.demander(c['version'], c.get('empreinte')))
            except Refus as e:
                return self._rendre(e.code, {'erreur': str(e)})
            except ErreurDocker as e:
                return self._rendre(502, {'erreur': str(e)[:300]})
            except Exception as e:                      # noqa: BLE001 - jamais de trace brute vers l'appli
                print(f'ksocle-maj: erreur interne : {e!r}', flush=True)
                return self._rendre(500, {'erreur': 'erreur interne du service (voir son journal)'})

        def do_PUT(self):
            self._rendre(405, {'erreur': 'méthode refusée'})

        do_DELETE = do_PATCH = do_PUT

    return Gestion


def servir(majeur: Majeur, jeton: str, hote: str = '0.0.0.0', port: int = 8090,
           connexions: int = CONNEXIONS_MAX) -> ServeurBorne:
    return ServeurBorne((hote, port), fabriquer(majeur, jeton), connexions)
