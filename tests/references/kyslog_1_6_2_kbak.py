# SPDX-License-Identifier: AGPL-3.0-or-later
"""Fichier de sauvegarde `.kbak` v1 — format commun à toutes les applis (norme docs/norme-sauvegarde-applis.md du
workspace, fixée le 2026-12-26), lecture et écriture en flux (fichiers de taille quelconque, mémoire bornée).

Octets, dans l'ordre :
1. ``KBAK1\\n`` (6 octets, magique) ;
2. en-tête JSON lisible sur une ligne UTF-8 terminée par ``\\n`` :
   ``{"format":1,"app":…,"version":…,"created":…,"host":…,"sha256":"<hex de l'archive tar.zst en clair>",
   "kdf":{"name":"scrypt","log_n":15,"r":8,"p":1,"salt":"<base64 16 octets>"},
   "cipher":{"name":"AES-256-GCM","nonce":"<base64 12 octets>"}}`` ;
3. le reste : l'archive tar + zstd chiffrée AES-256-GCM (étiquette de 16 octets en fin), clé = scrypt(phrase de
   passe UTF-8, sel, N=2^15, r=8, p=1, 32 octets), données authentifiées = la ligne d'en-tête exacte sans le ``\\n`` ;
4. dans le tar : ``manifest.json`` en premier (``{"app","version","created","host","files":[{"path","size",
   "sha256"}]}``) puis les éléments sous ``data/…``.

Lecture : magique, ``app``, version ≤ version installée, déchiffrement (échec = phrase fausse ou fichier altéré),
sha256 de l'archive = en-tête, manifeste en tête, sha256 et taille de chaque élément = manifeste, aucun élément hors
manifeste, aucun chemin hors de ``data/``.
"""
from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import re
import secrets
import tarfile
from datetime import datetime
from pathlib import Path, PurePosixPath

import zstandard
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from references.messages_kyslog_1_6_2 import Refus

MAGIC = b"KBAK1\n"
FORMAT = 1
EXTENSION = ".kbak"
LOG_N, SCRYPT_R, SCRYPT_P = 15, 8, 1
BLOC = 1 << 20
MAX_ENTETE = 4096
ETIQUETTE = 16
_NOM = re.compile(r"^[a-z0-9][a-z0-9-]*-[A-Za-z0-9._-]+-\d{8}-\d{6}-v[0-9][0-9A-Za-z.+-]*\.kbak$")


def cle(phrase: str, sel: bytes) -> bytes:
    return hashlib.scrypt(phrase.encode("utf-8"), salt=sel, n=1 << LOG_N, r=SCRYPT_R, p=SCRYPT_P,
                          maxmem=64 << 20, dklen=32)


def horodatage(t: float | None = None) -> str:
    """Date ISO 8601 locale avec décalage (2026-12-26T10:00:00+01:00)."""
    return (datetime.fromtimestamp(t).astimezone() if t is not None else datetime.now().astimezone()) \
        .isoformat(timespec="seconds")


def hote_propre(h: str) -> str:
    h = re.sub(r"[^A-Za-z0-9._-]+", "-", h or "").strip("-.")[:63]
    return h or "hote"


def nom_fichier(app: str, hote: str, version: str, t: float) -> str:
    """<appli>-<nom d'hôte>-<AAAAMMJJ-HHMMSS>-v<version>.kbak"""
    return f"{app}-{hote_propre(hote)}-{datetime.fromtimestamp(t).strftime('%Y%m%d-%H%M%S')}-v{version}{EXTENSION}"


def nom_valide(nom: str) -> bool:
    return bool(isinstance(nom, str) and len(nom) <= 200 and _NOM.match(nom))


def version_tuple(v: str) -> tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", str(v).split("-", 1)[0].split("+", 1)[0])[:4]) or (0,)


def sha256_fichier(chemin: Path) -> str:
    h = hashlib.sha256()
    with open(chemin, "rb") as f:
        for morceau in iter(lambda: f.read(BLOC), b""):
            h.update(morceau)
    return h.hexdigest()


# ---------------------------------------------------------------------------------------------- archive tar + zstd
def ecrire_archive(sortie: Path, manifeste: dict, elements: list[tuple[str, Path]], mtime: float) -> None:
    """tar (manifest.json en premier, puis chaque (chemin data/…, fichier local)) compressé zstd."""
    cctx = zstandard.ZstdCompressor(level=6)
    with open(sortie, "wb") as brut, cctx.stream_writer(brut, closefd=False) as z, \
            tarfile.open(fileobj=z, mode="w|", format=tarfile.PAX_FORMAT) as tar:
        m = json.dumps(manifeste, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        tar.addfile(_info("manifest.json", len(m), mtime), io.BytesIO(m))
        for nom, local in elements:
            with open(local, "rb") as f:
                tar.addfile(_info(nom, os.fstat(f.fileno()).st_size, mtime), f)


def _info(nom: str, taille: int, mtime: float) -> tarfile.TarInfo:
    ti = tarfile.TarInfo(nom)
    ti.size, ti.mtime, ti.mode, ti.type = taille, int(mtime), 0o600, tarfile.REGTYPE
    ti.uid = ti.gid = 0
    ti.uname = ti.gname = ""
    return ti


def _chemin_sur(nom: str) -> bool:
    p = PurePosixPath(nom)
    return (not p.is_absolute() and len(p.parts) >= 2 and p.parts[0] == "data"
            and all(x not in ("", ".", "..") for x in p.parts) and "\\" not in nom and "\x00" not in nom)


def extraire_archive(archive: Path, dest: Path, app: str) -> dict:
    """Décompresse et extrait dans `dest` (data/…) en vérifiant le manifeste ; renvoie le manifeste."""
    dctx = zstandard.ZstdDecompressor()
    vus: set[str] = set()
    try:
        with open(archive, "rb") as brut, dctx.stream_reader(brut) as z, tarfile.open(fileobj=z, mode="r|") as tar:
            premier = tar.next()
            if premier is None or premier.name != "manifest.json" or not premier.isfile() or premier.size > 64 << 20:
                raise Refus(422, "appbackup.archive", e="manifest.json")
            manifeste = json.loads(tar.extractfile(premier).read())
            if not isinstance(manifeste, dict) or not isinstance(manifeste.get("files"), list):
                raise Refus(422, "appbackup.archive", e="manifest.json")
            if manifeste.get("app") != app:
                raise Refus(422, "appbackup.appli", trouve=str(manifeste.get("app")), attendu=app)
            attendus = {}
            for f in manifeste["files"]:
                if not isinstance(f, dict) or not _chemin_sur(str(f.get("path", ""))):
                    raise Refus(422, "appbackup.archive", e=str(f)[:120])
                attendus[f["path"]] = f
            while (m := tar.next()) is not None:
                if not m.isfile() or m.name not in attendus or m.name in vus:
                    raise Refus(422, "appbackup.archive", e=m.name[:120])
                cible = dest / m.name
                cible.parent.mkdir(parents=True, exist_ok=True)
                h, n = hashlib.sha256(), 0
                src = tar.extractfile(m)
                with open(cible, "wb") as out:
                    for morceau in iter(lambda: src.read(BLOC), b""):
                        h.update(morceau)
                        n += len(morceau)
                        out.write(morceau)
                a = attendus[m.name]
                if h.hexdigest() != a.get("sha256") or n != a.get("size"):
                    raise Refus(422, "appbackup.element", p=m.name)
                vus.add(m.name)
    except (tarfile.TarError, zstandard.ZstdError, ValueError, EOFError) as e:
        raise Refus(422, "appbackup.archive", e=str(e)[:200])
    manquants = set(attendus) - vus
    if manquants:
        raise Refus(422, "appbackup.element", p=sorted(manquants)[0])
    return manifeste


# ---------------------------------------------------------------------------------------------- chiffrement
def chiffrer(archive: Path, sortie, meta: dict, phrase: str) -> dict:
    """Écrit le fichier .kbak dans le fichier binaire ouvert `sortie` ; meta = app, version, created, host."""
    if not phrase:
        raise Refus(422, "appbackup.phrase")
    sel, nonce = secrets.token_bytes(16), secrets.token_bytes(12)
    entete = {"format": FORMAT, "app": meta["app"], "version": meta["version"], "created": meta["created"],
              "host": meta["host"], "sha256": sha256_fichier(archive),
              "kdf": {"name": "scrypt", "log_n": LOG_N, "r": SCRYPT_R, "p": SCRYPT_P,
                      "salt": base64.b64encode(sel).decode()},
              "cipher": {"name": "AES-256-GCM", "nonce": base64.b64encode(nonce).decode()}}
    ligne = json.dumps(entete, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    enc = Cipher(algorithms.AES(cle(phrase, sel)), modes.GCM(nonce)).encryptor()
    enc.authenticate_additional_data(ligne)
    sortie.write(MAGIC + ligne + b"\n")
    with open(archive, "rb") as f:
        for morceau in iter(lambda: f.read(BLOC), b""):
            sortie.write(enc.update(morceau))
    sortie.write(enc.finalize())
    sortie.write(enc.tag)
    return entete


def lire_entete(f) -> tuple[dict, bytes]:
    """En-tête lisible sans la phrase de passe (f : fichier binaire positionné au début)."""
    if f.read(len(MAGIC)) != MAGIC:
        raise Refus(422, "appbackup.pas_kbak")
    ligne = f.readline(MAX_ENTETE + 1)
    if not ligne.endswith(b"\n"):
        raise Refus(422, "appbackup.entete", e="ligne 2")
    ligne = ligne[:-1]
    try:
        h = json.loads(ligne.decode("utf-8"))
        kdf, cip = h["kdf"], h["cipher"]
        ok = (h["format"] == FORMAT and isinstance(h["app"], str) and isinstance(h["version"], str)
              and isinstance(h["created"], str) and isinstance(h["host"], str)
              and re.fullmatch(r"[0-9a-f]{64}", h["sha256"]) and kdf["name"] == "scrypt"
              and kdf["log_n"] == LOG_N and kdf["r"] == SCRYPT_R and kdf["p"] == SCRYPT_P
              and len(base64.b64decode(kdf["salt"], validate=True)) == 16 and cip["name"] == "AES-256-GCM"
              and len(base64.b64decode(cip["nonce"], validate=True)) == 12)
    except (ValueError, KeyError, TypeError, UnicodeDecodeError) as e:
        raise Refus(422, "appbackup.entete", e=str(e)[:120])
    if not ok:
        raise Refus(422, "appbackup.entete", e="champs")
    return h, ligne


def controler_entete(h: dict, app: str, version_installee: str) -> None:
    if h["app"] != app:
        raise Refus(422, "appbackup.appli", trouve=h["app"], attendu=app)
    if version_tuple(h["version"]) > version_tuple(version_installee):
        raise Refus(422, "appbackup.trop_recent", v=h["version"], installee=version_installee)


def dechiffrer(chemin: Path, phrase: str, sortie_archive: Path) -> dict:
    """Déchiffre `chemin` vers `sortie_archive` (tar.zst) ; vérifie l'étiquette puis le sha256 de l'en-tête."""
    if not phrase:
        raise Refus(422, "appbackup.phrase")
    taille = os.path.getsize(chemin)
    with open(chemin, "rb") as f:
        h, ligne = lire_entete(f)
        debut = f.tell()
        reste = taille - debut - ETIQUETTE
        if reste < 0:
            raise Refus(422, "appbackup.dechiffrement")
        f.seek(taille - ETIQUETTE)
        tag = f.read(ETIQUETTE)
        f.seek(debut)
        dec = Cipher(algorithms.AES(cle(phrase, base64.b64decode(h["kdf"]["salt"]))),
                     modes.GCM(base64.b64decode(h["cipher"]["nonce"]))).decryptor()
        dec.authenticate_additional_data(ligne)
        empreinte = hashlib.sha256()
        with open(sortie_archive, "wb") as out:
            while reste > 0:
                morceau = f.read(min(BLOC, reste))
                if not morceau:
                    raise Refus(422, "appbackup.dechiffrement")
                reste -= len(morceau)
                clair = dec.update(morceau)
                empreinte.update(clair)
                out.write(clair)
            try:
                fin = dec.finalize_with_tag(tag)
            except InvalidTag:
                raise Refus(422, "appbackup.dechiffrement")
            empreinte.update(fin)
            out.write(fin)
    if empreinte.hexdigest() != h["sha256"]:
        raise Refus(422, "appbackup.empreinte")
    return h
