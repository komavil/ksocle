# SPDX-License-Identifier: AGPL-3.0-or-later
"""Lancement : python -m ksocle_maj [sante | proxy | sante-proxy | oublier]

  (rien)        service de mise à jour (port 8090)
  proxy         proxy filtrant du socket Docker (port 2375, seul à monter le socket ; voir proxy.py)
  sante, sante-proxy   contrôles de santé (HEALTHCHECK)
  oublier       efface une opération restée sur disque (après vérification à la main)

Réglages (posés par l'administrateur dans le docker-compose de l'appli, jamais par l'appli) :
  KSOCLE_MAJ_PROJET            projet Compose de l'appli (nom du compose, « name: »)               obligatoire
  KSOCLE_MAJ_DEPOT             dépôt de l'image, sans étiquette (ghcr.io/<propriétaire>/<appli>)   obligatoire
  KSOCLE_MAJ_SERVICES          services à mettre à jour, séparés par des virgules                  obligatoire
  KSOCLE_MAJ_SOURCE            org.opencontainers.image.source attendu (facultatif)
  KSOCLE_MAJ_DOCKER            adresse du proxy de socket (défaut tcp://ksocle-maj-proxy:2375)
  KSOCLE_MAJ_JETON             fichier du jeton partagé (défaut /run/ksocle-maj/jeton)
  KSOCLE_MAJ_EMPREINTE         1 (défaut) : empreinte annoncée par la release obligatoire ; 0 : facultative
  KSOCLE_MAJ_DELAI_SANTE       secondes d'attente de la santé d'un conteneur (défaut 300)
  KSOCLE_MAJ_PORT              port d'écoute (défaut 8090)
  KSOCLE_MAJ_SOCKET_INTERNE    proxy : socket du moteur monté dans le conteneur (défaut /var/run/docker.sock)
  KSOCLE_MAJ_PROXY_PORT        proxy : port d'écoute (défaut 2375)
  KSOCLE_MAJ_PROXY_CLIENT      proxy : nom du seul client admis (défaut ksocle-maj)
L'opération en cours est notée dans <dossier du jeton>/operation.json (réparée au démarrage si elle a été coupée).
"""
from __future__ import annotations

import os
import signal
import sys
import urllib.request

from .docker import Docker, ErreurDocker
from .serveur import ecrire_jeton, effacer_jeton, servir
from .service import Majeur, Reglages


def reglages(env=os.environ) -> Reglages:
    def nombre(cle: str, defaut: float, mini: float, maxi: float) -> float:
        try:
            v = float(env.get(cle, defaut))
        except ValueError:
            raise ValueError(f'{cle} : nombre attendu') from None
        if not mini <= v <= maxi:
            raise ValueError(f'{cle} : entre {mini} et {maxi}')
        return v
    return Reglages(projet=env.get('KSOCLE_MAJ_PROJET', ''), depot=env.get('KSOCLE_MAJ_DEPOT', ''),
                    services=tuple(s.strip() for s in env.get('KSOCLE_MAJ_SERVICES', '').split(',') if s.strip()),
                    source=env.get('KSOCLE_MAJ_SOURCE', ''),
                    exiger_empreinte=env.get('KSOCLE_MAJ_EMPREINTE', '1') != '0',
                    delai_sante=nombre('KSOCLE_MAJ_DELAI_SANTE', 300, 30, 3600))


def sante(port: int) -> int:
    try:
        with urllib.request.urlopen(f'http://127.0.0.1:{port}/v1/sante', timeout=4) as r:
            return 0 if r.status == 200 else 1
    except OSError:
        return 1


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    port = int(os.environ.get('KSOCLE_MAJ_PORT', '8090'))
    if argv[:1] == ['sante']:
        return sante(port)
    if argv[:1] == ['oublier']:
        # opération restée sur disque (retour arrière impossible, vérifié à la main) : docker compose exec ksocle-maj
        # python -m ksocle_maj oublier, puis docker compose restart ksocle-maj
        f = os.path.join(os.path.dirname(os.environ.get('KSOCLE_MAJ_JETON', '/run/ksocle-maj/jeton')), 'operation.json')
        try:
            os.unlink(f)
            print(f'ksocle-maj: {f} effacé', flush=True)
        except FileNotFoundError:
            print('ksocle-maj: aucune opération en attente', flush=True)
        return 0
    if argv[:1] == ['sante-proxy']:
        from .proxy import sante as sante_proxy
        return sante_proxy(int(os.environ.get('KSOCLE_MAJ_PROXY_PORT', '2375')))
    try:
        r = reglages()
        if argv[:1] == ['proxy']:
            from . import proxy
            return proxy.main(r)
        docker = Docker(os.environ.get('KSOCLE_MAJ_DOCKER', 'tcp://ksocle-maj-proxy:2375'))
    except (ValueError, ErreurDocker) as e:
        print(f'ksocle-maj: réglage refusé : {e}', file=sys.stderr, flush=True)
        return 2
    fichier_jeton = os.environ.get('KSOCLE_MAJ_JETON', '/run/ksocle-maj/jeton')
    majeur = Majeur(docker, r, fichier_operation=os.path.join(os.path.dirname(fichier_jeton), 'operation.json'))
    try:
        majeur.reprendre()
    except ErreurDocker as e:
        print(f'ksocle-maj: reprise impossible au démarrage : {e}', flush=True)
    jeton = ecrire_jeton(fichier_jeton)
    srv = servir(majeur, jeton, port=port)

    def arret(*_):
        effacer_jeton(fichier_jeton)              # service arrêté : plus de jeton valable dans le volume
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, arret)
    print(f'ksocle-maj: prêt (projet {r.projet}, dépôt {r.depot}, services {", ".join(r.services)})', flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        effacer_jeton(fichier_jeton)
    return 0


if __name__ == '__main__':
    sys.exit(main())
