# SPDX-License-Identifier: AGPL-3.0-or-later
"""Logique de la mise à jour : contrôles, remplacement des conteneurs, santé, retour arrière.

Ce que l'appli peut demander : une version (X.Y.Z) et l'empreinte (sha256) que la release annonce pour l'image de
cette version. Tout le reste vient de la configuration du service, posée par l'administrateur dans le compose
(projet, dépôt de l'image, services) : l'appli ne choisit ni l'image, ni le dépôt, ni les conteneurs, ni leurs
réglages. Un conteneur recréé reprend exactement la configuration de l'ancien (volumes, ports, réseaux, droits,
limites) ; seule l'image change.
"""
from __future__ import annotations

import copy
import json
import os
import re
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime

from .docker import Docker, ErreurDocker

SUFFIXES = ('alpha', 'beta', 'rc')         # x.y.z-alpha < x.y.z-beta < x.y.z-rc < x.y.z, comme ksocle.version
SEMVER = re.compile(r'^(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})(?:-(alpha|beta|rc))?\Z')
EMPREINTE = re.compile(r'^sha256:[0-9a-f]{64}\Z')
DEPOT = re.compile(r'^[a-z0-9][a-z0-9.-]*(:[0-9]{1,5})?(/[a-z0-9][a-z0-9._-]*){1,4}\Z')
SERVICE = re.compile(r'^[a-z0-9][a-z0-9_-]{0,62}\Z')
PROJET = re.compile(r'^[a-z0-9][a-z0-9_-]{0,62}\Z')
L_PROJET = 'com.docker.compose.project'
L_SERVICE = 'com.docker.compose.service'
L_IMAGE_COMPOSE = 'com.docker.compose.image'
L_ONEOFF = 'com.docker.compose.oneoff'
L_VERSION = 'org.opencontainers.image.version'
L_SOURCE = 'org.opencontainers.image.source'
SUFFIXE_ANCIEN = '-ksocle-ancien'
NOM_MAX = 128 - len(SUFFIXE_ANCIEN)
# champs de Config repris de l'ancienne image quand le conteneur ne les a pas changés : la nouvelle image donne les siens
CHAMPS_IMAGE = ('Cmd', 'Entrypoint', 'WorkingDir', 'User', 'Healthcheck', 'ExposedPorts', 'Volumes', 'StopSignal',
                'Shell', 'OnBuild', 'ArgsEscaped')


class Refus(Exception):
    """Demande refusée avant toute action (code HTTP rendu à l'appli)."""

    def __init__(self, message: str, code: int = 422):
        super().__init__(message)
        self.code = code


def cle(v: str) -> tuple[int, int, int, int]:
    m = SEMVER.match(v or '')
    if not m:
        raise Refus(f'version SemVer X.Y.Z (ou X.Y.Z-alpha, -beta, -rc) attendue : {v!r}')
    return (*(int(x) for x in m.groups()[:3]), SUFFIXES.index(m[4]) if m[4] else len(SUFFIXES))


def depot_de(ref: str) -> str:
    """« ghcr.io/o/app:1.2.3 », « ghcr.io/o/app@sha256:… » → « ghcr.io/o/app »."""
    r = (ref or '').split('@', 1)[0]
    tete, _, queue = r.rpartition('/')
    if ':' in queue:
        queue = queue.split(':', 1)[0]
    return f'{tete}/{queue}' if tete else queue


@dataclass
class Reglages:
    projet: str
    depot: str
    services: tuple[str, ...]
    source: str = ''                 # org.opencontainers.image.source attendu (vide : non contrôlé)
    exiger_empreinte: bool = True
    delai_sante: float = 300.0
    stable_sans_sante: float = 20.0  # conteneur sans HEALTHCHECK : en marche sans redémarrage pendant ce temps
    delai_arret: int = 30
    pas: float = 2.0

    def __post_init__(self):
        if not PROJET.match(self.projet or ''):
            raise ValueError(f'projet Compose refusé : {self.projet!r}')
        if not DEPOT.match(self.depot or ''):
            raise ValueError(f'dépôt d\'image refusé : {self.depot!r}')
        if not self.services or any(not SERVICE.match(s) for s in self.services):
            raise ValueError(f'services refusés : {self.services!r}')
        if any(s.startswith('ksocle-maj') for s in self.services):
            raise ValueError('le service de mise à jour et son proxy ne se mettent pas à jour eux-mêmes')


@dataclass
class Etat:
    etat: str = 'inactif'           # inactif | en_cours | reussi | echec | retour_arriere | retour_arriere_echoue
    version: str | None = None
    debut: float | None = None
    fin: float | None = None
    erreur: str | None = None
    journal: list[str] = field(default_factory=list)

    def vers_dict(self) -> dict:
        return {'etat': self.etat, 'version': self.version, 'debut': self.debut, 'fin': self.fin,
                'erreur': self.erreur, 'journal': list(self.journal[-200:])}


def _cree_apres(cree, debut) -> bool:
    """`Created` du moteur (RFC 3339, nanosecondes) postérieur à `debut` (époque, 5 s de marge d'horloge)."""
    if not isinstance(cree, str) or not isinstance(debut, (int, float)):
        return False
    m = re.fullmatch(r'(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(\.\d+)?(Z|[+-]\d\d:\d\d)', cree.strip())
    if not m:
        return False
    try:
        t = datetime.fromisoformat(m[1] + (m[3] if m[3] != 'Z' else '+00:00')).timestamp()
    except ValueError:
        return False
    return t + float('0' + (m[2] or '.0')) >= debut - 5


class Majeur:
    def __init__(self, docker: Docker, reglages: Reglages, horloge=time.monotonic, dormir=time.sleep,
                 journal=print, fichier_operation: str | None = None):
        self.d = docker
        self.r = reglages
        self.horloge = horloge
        self.dormir = dormir
        self._log = journal
        self._verrou = threading.Lock()
        self.etat = Etat()
        # opération en cours écrite sur disque (volume du service) : une mise à jour coupée (arrêt, OOM, redémarrage
        # de l'hôte) est réparée au démarrage suivant, au lieu de laisser une version non contrôlée en service
        self.fichier_operation = fichier_operation

    # ------------------------------------------------------------------ opération sur disque
    def _ecrire_operation(self, version: str, fait: list, complet: bool = False) -> None:
        if not self.fichier_operation:
            return
        d = json.dumps({'version': version, 'pas': fait, 'complet': complet}).encode()
        tmp = f'{self.fichier_operation}.{os.getpid()}.{threading.get_ident()}'
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, d)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, self.fichier_operation)

    def _effacer_operation(self) -> None:
        if self.fichier_operation:
            try:
                os.unlink(self.fichier_operation)
            except FileNotFoundError:
                pass

    def _lire_operation(self) -> dict | None:
        if not self.fichier_operation:
            return None
        try:
            with open(self.fichier_operation, 'rb') as f:
                op = json.loads(f.read(1 << 20))
        except FileNotFoundError:
            return None
        except (OSError, ValueError):
            return {'illisible': True}
        if not isinstance(op, dict) or not isinstance(op.get('pas'), list):
            return {'illisible': True}
        return op

    def note(self, texte: str) -> None:
        self.etat.journal.append(time.strftime('%H:%M:%S ') + texte)
        self._log(f'ksocle-maj: {texte}', flush=True)

    # ------------------------------------------------------------------ inventaire
    def _cibles(self) -> list[dict]:
        """Conteneurs des services nommés du projet (contrôle des étiquettes refait sur chaque conteneur)."""
        res = []
        for c in self.d.conteneurs(self.r.projet):
            lab = c.get('Labels') or {}
            if lab.get(L_PROJET) != self.r.projet or lab.get(L_SERVICE) not in self.r.services:
                continue
            if str(lab.get(L_ONEOFF, '')).lower() == 'true':
                continue                    # « docker compose run » : jamais repris ni relancé
            res.append(c)
        return res

    def _nom(self, c: dict) -> str:
        n = (c.get('Names') or [c.get('Name') or ''])[0]
        return n.lstrip('/')

    def inventaire(self) -> dict:
        """Version et santé de chaque conteneur visé (lecture seule)."""
        out = []
        for c in self._cibles():
            i = self.d.conteneur(c['Id'])
            out.append({'service': (i['Config'].get('Labels') or {}).get(L_SERVICE), 'nom': i['Name'].lstrip('/'),
                        'image': i['Config'].get('Image'),
                        'version': (i['Config'].get('Labels') or {}).get(L_VERSION),
                        'etat': i['State'].get('Status'), 'sante': (i['State'].get('Health') or {}).get('Status')})
        return {'projet': self.r.projet, 'depot': self.r.depot, 'services': list(self.r.services), 'conteneurs': out}

    # ------------------------------------------------------------------ contrôles avant action
    def controler(self, version: str, empreinte: str | None) -> list[dict]:
        """Contrôles sans effet ; rend les conteneurs à remplacer (inspection complète)."""
        cible = cle(version)
        if empreinte is not None and not (isinstance(empreinte, str) and EMPREINTE.match(empreinte)):
            raise Refus('empreinte sha256:<64 hexadécimaux> attendue')
        if self.r.exiger_empreinte and not empreinte:
            raise Refus('empreinte de l\'image annoncée par la release obligatoire')
        conts = [self.d.conteneur(c['Id']) for c in self._cibles()]
        noms = {self._nom(c) for c in self.d.conteneurs(self.r.projet)}
        restes = sorted(n for n in noms if n.endswith(SUFFIXE_ANCIEN))
        if restes:
            raise Refus(f'conteneur d\'une mise à jour interrompue présent : {", ".join(restes)} '
                        '(voir la documentation, « reprise »)', 409)
        if self._lire_operation():
            raise Refus('une mise à jour interrompue n\'a pas pu être réparée au démarrage : voir le journal du '
                        'service (docker compose logs ksocle-maj)', 409)
        par_service: dict = {}
        for i in conts:
            par_service.setdefault((i['Config'].get('Labels') or {}).get(L_SERVICE), []).append(i)
        manque = [s for s in self.r.services if s not in par_service]
        if manque:
            raise Refus(f'service sans conteneur dans le projet {self.r.projet} : {", ".join(manque)}', 409)
        plusieurs = sorted(s for s, l in par_service.items() if len(l) > 1)
        if plusieurs:
            raise Refus(f'plusieurs conteneurs pour {", ".join(plusieurs)} (répliques) : mise à jour par docker '
                        'compose pull && docker compose up -d', 409)
        for i in conts:
            n = i['Name'].lstrip('/')
            if (i.get('State') or {}).get('Status') != 'running':
                raise Refus(f'{n} n\'est pas en marche : rien n\'est changé', 409)
            if len(n) > NOM_MAX:
                raise Refus(f'{n} : nom trop long pour la mise à jour ({NOM_MAX} caractères au plus)', 409)
            try:
                self.d.conteneur(n + SUFFIXE_ANCIEN)
            except ErreurDocker as e:
                if e.code != 404:
                    raise Refus(f'{n + SUFFIXE_ANCIEN} : nom déjà pris sur l\'hôte ({e})', 409) from None
            else:
                raise Refus(f'{n + SUFFIXE_ANCIEN} : nom déjà pris sur l\'hôte', 409)
        for i in conts:
            lab = i['Config'].get('Labels') or {}
            if lab.get(L_PROJET) != self.r.projet:
                raise Refus('conteneur hors du projet', 409)
            if depot_de(i['Config'].get('Image', '')) != self.r.depot:
                raise Refus(f'{i["Name"].lstrip("/")} : image d\'un autre dépôt ({i["Config"].get("Image")}), refusé', 409)
            actuelle = lab.get(L_VERSION)
            if not actuelle or not SEMVER.match(actuelle):
                raise Refus(f'{i["Name"].lstrip("/")} : version actuelle illisible (étiquette {L_VERSION})', 409)
            if cle(actuelle) >= cible:
                raise Refus(f'{version} n\'est pas plus récente que la version installée ({actuelle})', 409)
        return conts

    def _image_verifiee(self, version: str, empreinte: str | None) -> dict:
        ref = f'{self.r.depot}:{version}'
        self.note(f'téléchargement de {ref}')
        self.d.tirer(self.r.depot, version)
        img = self.d.image(ref)
        lab = (img.get('Config') or {}).get('Labels') or {}
        if lab.get(L_VERSION) != version:
            raise Refus(f'image {ref} : étiquette {L_VERSION} = {lab.get(L_VERSION)!r}, {version} attendue')
        if self.r.source and lab.get(L_SOURCE) != self.r.source:
            raise Refus(f'image {ref} : source {lab.get(L_SOURCE)!r}, {self.r.source} attendue')
        digests = img.get('RepoDigests') or []
        if empreinte and f'{self.r.depot}@{empreinte}' not in digests:
            raise Refus(f'image {ref} : empreinte différente de celle annoncée par la release ({empreinte})')
        self.note(f'image contrôlée : {img["Id"][:19]}…, empreinte {"annoncée" if empreinte else "non annoncée"}')
        return img

    # ------------------------------------------------------------------ recréation
    @staticmethod
    def corps(ancien: dict, image_ancienne: dict, image_nouvelle: dict, ref: str) -> dict:
        """Corps de POST /containers/create : la configuration de l'ancien conteneur, image changée. Les valeurs que
        le conteneur tenait de l'ancienne image (variables, commande, santé…) sont retirées pour que la nouvelle
        image donne les siennes."""
        cfg = copy.deepcopy(ancien['Config'])
        ic = (image_ancienne or {}).get('Config') or {}
        env_img = set(ic.get('Env') or [])
        cfg['Env'] = [e for e in (cfg.get('Env') or []) if e not in env_img]
        for k in CHAMPS_IMAGE:
            if k in cfg and cfg.get(k) == ic.get(k):
                cfg.pop(k)
        lab_img = ic.get('Labels') or {}
        cfg['Labels'] = {k: v for k, v in (cfg.get('Labels') or {}).items() if lab_img.get(k) != v}
        if L_IMAGE_COMPOSE in cfg['Labels']:
            cfg['Labels'][L_IMAGE_COMPOSE] = image_nouvelle['Id']
        cfg['Image'] = ref
        cfg.pop('MacAddress', None)
        if cfg.get('Hostname') == ancien['Id'][:12]:
            cfg.pop('Hostname')               # nom d'hôte par défaut = identifiant : le nouveau aura le sien
        corps = dict(cfg)
        hc = copy.deepcopy(ancien.get('HostConfig') or {})
        # chemins masqués / en lecture seule : valeurs par défaut du moteur au moment de l'ancienne création ; les
        # renvoyer figerait l'ancienne liste (durcissements ajoutés depuis par le moteur perdus)
        if not any(str(o).replace(' ', '') == 'systempaths=unconfined' for o in hc.get('SecurityOpt') or []):
            hc.pop('MaskedPaths', None)
            hc.pop('ReadonlyPaths', None)
        Majeur._volumes_anonymes(ancien, hc)
        corps['HostConfig'] = hc
        mode = str(corps['HostConfig'].get('NetworkMode') or '')
        if mode not in ('host', 'none') and not mode.startswith('container:'):
            points = {}
            for n, v in ((ancien.get('NetworkSettings') or {}).get('Networks') or {}).items():
                p = {}
                alias = [a for a in (v.get('Aliases') or []) if a != ancien['Id'][:12]]
                if alias:
                    p['Aliases'] = alias
                for k in ('IPAMConfig', 'Links', 'DriverOpts'):
                    if v.get(k):
                        p[k] = v[k]
                points[n] = p
            if points:
                corps['NetworkingConfig'] = {'EndpointsConfig': points}
        return corps

    @staticmethod
    def _volumes_anonymes(ancien: dict, hc: dict) -> None:
        """Volumes sans nom (VOLUME de l'image, « volumes: [/data] » du compose) : repris par leur nom réel, comme
        le fait docker compose à la recréation ; sinon le nouveau conteneur partirait d'un volume vide."""
        reels = {m.get('Destination'): m.get('Name') for m in ancien.get('Mounts') or []
                 if m.get('Type') == 'volume' and m.get('Name') and m.get('Destination')}
        cibles = set()
        for b in hc.get('Binds') or []:
            morceaux = str(b).split(':')
            if len(morceaux) >= 2:
                cibles.add(morceaux[1])
        mounts = hc.get('Mounts') or []
        for m in mounts:
            cibles.add(m.get('Target'))
            if m.get('Type') == 'volume' and not m.get('Source') and reels.get(m.get('Target')):
                m['Source'] = reels[m['Target']]
        for dest, nom in reels.items():
            if dest not in cibles:
                mounts.append({'Type': 'volume', 'Source': nom, 'Target': dest})
        if mounts:
            hc['Mounts'] = mounts

    def _attendre_sante(self, ident: str) -> None:
        fin = self.horloge() + self.r.delai_sante
        stable_depuis = None
        redemarrages = None
        while True:
            i = self.d.conteneur(ident)
            st = i.get('State') or {}
            redemarrages = i.get('RestartCount', 0) if redemarrages is None else redemarrages
            if st.get('Status') in ('exited', 'dead') or st.get('Restarting') or i.get('RestartCount', 0) > redemarrages:
                raise Refus(f'conteneur arrêté ou qui redémarre (état {st.get("Status")}, code {st.get("ExitCode")})')
            sante = (st.get('Health') or {}).get('Status')
            if sante == 'healthy':
                return
            if sante == 'unhealthy':
                raise Refus('santé : unhealthy')
            if sante is None and st.get('Status') == 'running':
                stable_depuis = stable_depuis if stable_depuis is not None else self.horloge()
                if self.horloge() - stable_depuis >= self.r.stable_sans_sante:
                    return
            if self.horloge() >= fin:
                raise Refus(f'santé non atteinte en {int(self.r.delai_sante)} s (dernier état : {sante or st.get("Status")})')
            self.dormir(self.r.pas)

    def _remplacer(self, ancien: dict, img_nouvelle: dict, ref: str, fait: list, version: str) -> None:
        nom = ancien['Name'].lstrip('/')
        img_ancienne = self.d.image(ancien['Image'])
        corps = self.corps(ancien, img_ancienne, img_nouvelle, ref)
        # le pas est noté AVANT l'arrêt : quoi qu'il arrive ensuite, le retour arrière relance l'ancien conteneur
        pas_ = {'nom': nom, 'ancien': ancien['Id'], 'nouveau': None, 'renomme': False, 'image': ref,
                'debut': time.time()}
        fait.append(pas_)
        self._ecrire_operation(version, fait)
        self.note(f'{nom} : arrêt de l\'ancien conteneur')
        self.d.arreter(ancien['Id'], self.r.delai_arret)
        self.d.renommer(ancien['Id'], nom + SUFFIXE_ANCIEN)
        pas_['renomme'] = True
        self._ecrire_operation(version, fait)
        pas_['nouveau'] = self.d.creer(nom, corps)
        self._ecrire_operation(version, fait)
        cree = self.d.conteneur(pas_['nouveau'])
        if cree.get('Image') != img_nouvelle['Id']:
            raise Refus(f'{nom} : le conteneur créé ne porte pas l\'image contrôlée')
        self.d.demarrer(pas_['nouveau'])
        self.note(f'{nom} : nouveau conteneur démarré, attente de la santé')
        self._attendre_sante(pas_['nouveau'])
        self.note(f'{nom} : sain')

    def _retour(self, fait: list) -> bool:
        ok = True
        for p in reversed(fait):
            try:
                try:
                    self.d.conteneur(p['ancien'])
                except ErreurDocker as e:
                    if e.code != 404:
                        raise
                    # ancien disparu (supprimé à la main, compose up…) : rien à remettre, et surtout rien à supprimer
                    self.note(f'{p["nom"]} : ancien conteneur absent, rien n\'est touché')
                    continue
                nouveau = p.get('nouveau')
                if not nouveau:
                    # coupure entre la création et la note sur disque : le conteneur du nom visé est le nouveau
                    # seulement s'il porte l'image visée et a été créé après le début de ce pas (jamais un conteneur
                    # recréé par l'administrateur depuis, avec l'image du compose)
                    try:
                        cur = self.d.conteneur(p['nom'])
                        lab = (cur.get('Config') or {}).get('Labels') or {}
                        if (cur['Id'] != p['ancien'] and lab.get(L_PROJET) == self.r.projet
                                and lab.get(L_SERVICE) in self.r.services
                                and (cur.get('Config') or {}).get('Image') == p.get('image')
                                and _cree_apres(cur.get('Created'), p.get('debut'))):
                            nouveau = cur['Id']
                    except ErreurDocker as e:
                        if e.code != 404:
                            raise
                if nouveau:
                    try:
                        self.d.arreter(nouveau, self.r.delai_arret)
                        self.d.supprimer(nouveau)
                    except ErreurDocker as e:
                        if e.code != 404:
                            raise
                if self.d.conteneur(p['ancien'])['Name'].lstrip('/') != p['nom']:
                    self.d.renommer(p['ancien'], p['nom'])
                self.d.demarrer(p['ancien'])
                self._attendre_sante(p['ancien'])
                self.note(f'{p["nom"]} : ancienne version remise en service')
            except Exception as e:                       # noqa: BLE001 - chaque pas est tenté, l'échec est noté
                ok = False
                self.note(f'{p.get("nom")} : retour arrière impossible : {e}')
        return ok

    # ------------------------------------------------------------------ point d'entrée
    def demander(self, version: str, empreinte: str | None) -> dict:
        """Contrôles synchrones puis mise à jour dans un fil ; rend l'état. Refus si une mise à jour tourne."""
        if not self._verrou.acquire(blocking=False):
            raise Refus('une mise à jour est déjà en cours', 409)
        try:
            conts = self.controler(version, empreinte)
        except BaseException:
            self._verrou.release()
            raise
        self.etat = Etat(etat='en_cours', version=version, debut=time.time())
        self.note(f'mise à jour vers {version} demandée ({", ".join(i["Name"].lstrip("/") for i in conts)})')
        rendu = self.etat.vers_dict()
        try:
            threading.Thread(target=self._executer, args=(version, empreinte, conts), daemon=True).start()
        except BaseException as e:
            # fil impossible à créer (processus à sa limite) : rien n'a été touché, le verrou est rendu
            self.etat.etat, self.etat.erreur, self.etat.fin = 'echec', f'fil de mise à jour impossible : {e}', time.time()
            self._verrou.release()
            raise Refus('mise à jour impossible à lancer pour le moment (ressources du service épuisées)', 503) from e
        return rendu

    def _executer(self, version: str, empreinte: str | None, conts: list[dict]) -> None:
        fait: list = []
        try:
            img = self._image_verifiee(version, empreinte)
            ref = f'{self.r.depot}:{version}'
            for ancien in conts:
                self._remplacer(ancien, img, ref, fait, version)
            self._ecrire_operation(version, fait, complet=True)
            for p in fait:
                try:
                    self.d.supprimer(p['ancien'])
                except ErreurDocker as e:
                    self.note(f'{p["nom"]} : ancien conteneur non supprimé : {e}')
            self.etat.etat = 'reussi'
            self.note(f'mise à jour vers {version} réussie')
            # un « docker compose up -d » ultérieur recrée les conteneurs depuis l'image écrite dans le compose : si
            # elle reste à l'ancienne version (version figée dans .env, ou latest sans pull), l'appli y reviendrait
            self.note(f'à reporter dans le .env du compose : version de l\'image = {version} (sinon un docker compose '
                      'up -d ultérieur reviendrait à l\'ancienne image)')
            self._effacer_operation()
        except Exception as e:                           # noqa: BLE001 - toute erreur mène au retour arrière
            self.etat.erreur = str(e)[:500]
            self.note(f'échec : {e}')
            if fait:
                ok = self._retour(fait)
                self.etat.etat = 'retour_arriere' if ok else 'retour_arriere_echoue'
                if ok:
                    self._effacer_operation()     # échec du retour : l'opération reste, mises à jour refusées
            else:
                self.etat.etat = 'echec'
                self._effacer_operation()
        finally:
            self.etat.fin = time.time()
            self._verrou.release()

    # ------------------------------------------------------------------ reprise au démarrage
    def _sain(self, ident: str) -> bool:
        """Contrôle instantané (reprise) : en marche et healthy, ou en marche sans healthcheck."""
        try:
            i = self.d.conteneur(ident)
        except ErreurDocker:
            return False
        st = i.get('State') or {}
        sante = (st.get('Health') or {}).get('Status')
        return st.get('Status') == 'running' and not st.get('Restarting') and sante in ('healthy', None)

    def reprendre(self) -> list[str]:
        """Au démarrage du service. Une opération notée sur disque est réparée : nouvelle version complète et saine
        → anciens conteneurs supprimés ; sinon retour arrière complet (anciens conteneurs remis en service). Sans
        opération notée : un conteneur « <nom>-ksocle-ancien » sans conteneur « <nom> » est renommé et redémarré ;
        si les deux existent, rien n'est touché (l'administrateur décide)."""
        op = self._lire_operation()
        if op and not op.get('illisible'):
            pas_ = [p for p in op['pas'] if isinstance(p, dict) and p.get('ancien') and p.get('nom')]
            complet = bool(op.get('complet')) and all(p.get('nouveau') for p in pas_)
            if complet and all(self._sain(p['nouveau']) for p in pas_):
                for p in pas_:
                    try:
                        self.d.supprimer(p['ancien'])
                    except ErreurDocker as e:
                        self.note(f'reprise : ancien conteneur {p["nom"]} non supprimé : {e}')
                self.note(f'reprise : mise à jour vers {op.get("version")} terminée (version saine)')
                self._effacer_operation()
                return [p['nom'] for p in pas_]
            self.note(f'reprise : mise à jour vers {op.get("version")} interrompue, retour arrière')
            self.etat = Etat(etat='en_cours', version=op.get('version'), debut=time.time())
            ok = self._retour(pas_)
            self.etat.etat, self.etat.fin = ('retour_arriere' if ok else 'retour_arriere_echoue'), time.time()
            self.etat.erreur = 'mise à jour interrompue (arrêt du service pendant l\'opération)'
            if ok:
                self._effacer_operation()
            return [p['nom'] for p in pas_] if ok else []
        if op and op.get('illisible'):
            self.note('reprise : fichier d\'opération illisible, rien n\'est changé (mises à jour refusées)')
            return []
        faits = []
        tous = self.d.conteneurs(self.r.projet)
        noms = {self._nom(c) for c in tous}
        for c in tous:
            n = self._nom(c)
            lab = c.get('Labels') or {}
            if not n.endswith(SUFFIXE_ANCIEN) or lab.get(L_SERVICE) not in self.r.services:
                continue
            nom = n[:-len(SUFFIXE_ANCIEN)]
            if nom in noms:
                self.note(f'reprise : {n} et {nom} présents, rien n\'est changé')
                continue
            try:
                self.d.renommer(c['Id'], nom)
                self.d.demarrer(c['Id'])
                faits.append(nom)
                self.note(f'reprise : {nom} remis en service depuis {n}')
            except ErreurDocker as e:
                self.note(f'reprise de {n} impossible : {e}')
        return faits
