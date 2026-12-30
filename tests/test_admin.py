# SPDX-License-Identifier: AGPL-3.0-or-later
"""ksocle.admin (profil local) : socle neutre (aucun nom d'appli en dur, Python et web) et sauvegarde de bout en
bout par l'API d'une appli minimale : réglages, sauvegarde vers un dossier, fichier lu par ksocle.kbak, aperçu,
mauvaise phrase refusée, restauration appliquée au redémarrage. Les tests complets de l'administration (accès,
OIDC, AD, alertes, configuration) restent dans les applis qui l'utilisent (kyslog, kisk, automation)."""
import ast
import re
from pathlib import Path

import pytest

import ksocle
from ksocle import kbak

pytest.importorskip('fastapi')
pytest.importorskip('httpx')

PY = Path(ksocle.__file__).parent
JS = Path(ksocle.chemin_web())
NOMS = re.compile(r'kyslog|kisk|automation|kbmc|kassette|kigrate|kastel|kstore|kvcp', re.I)
PHRASE = 'phrase-de-passe-du-test-admin'
H = {'X-Essai-Cle': 'cle-test', 'X-Requested-With': 'essai'}


def _docstrings(arbre):
    ids = set()
    for n in ast.walk(arbre):
        if isinstance(n, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)) and n.body:
            p = n.body[0]
            if isinstance(p, ast.Expr) and isinstance(p.value, ast.Constant):
                ids.add(id(p.value))
    return ids


def test_python_sans_nom_en_dur():
    trouves = []
    for f in sorted(PY.rglob('*.py')):
        if f.parent.name == 'ports':
            continue                         # schémas Ports : catalogue de logos (noms de produits), voulu
        arbre = ast.parse(f.read_text(encoding='utf-8'))
        docs = _docstrings(arbre)
        for n in ast.walk(arbre):
            if isinstance(n, ast.Constant) and isinstance(n.value, str) and id(n) not in docs and NOMS.search(n.value):
                trouves.append(f'{f.relative_to(PY)}:{n.lineno} {n.value[:80]!r}')
    assert trouves == []


def test_web_sans_nom_en_dur():
    trouves = []
    for f in sorted((JS / 'socle').glob('*')):
        code = re.sub(r'/\*.*?\*/', '', f.read_text(encoding='utf-8'), flags=re.S)
        for i, ligne in enumerate(code.splitlines(), 1):
            if not ligne.lstrip().startswith('//') and NOMS.search(ligne):
                trouves.append(f'{f.name}:{i} {ligne.strip()[:100]}')
    assert trouves == []


def _demarrer(donnees: Path):
    from fastapi import FastAPI
    from ksocle.admin import Appli, Socle, restauration_au_demarrage
    donnees.mkdir(parents=True, exist_ok=True)
    restauration_au_demarrage(donnees)
    socle = Socle(Appli(nom='essai', version='1.2.0', donnees=donnees, base=donnees / 'essai.sqlite',
                        cle_passerelle='cle-test', reauth_passerelle=True))
    socle.sauvegarde.quitter = lambda: None
    app = FastAPI()
    socle.installer(app)
    return app, socle


def test_sauvegarde_bout_en_bout(tmp_path):
    from fastapi.testclient import TestClient
    d, cible = tmp_path / 'd', tmp_path / 'nas'
    cible.mkdir()
    app, socle = _demarrer(d)
    with TestClient(app) as c:
        r = c.post('/api/v1/access/local', json={'username': 'compte-test', 'password': 'un-long-mot-de-passe',
                                                 'confirmation': 'un-long-mot-de-passe', 'role': 'reader',
                                                 'totp': False}, headers=H)
        assert r.status_code == 200, r.text
        r = c.put('/api/v1/appbackup', json={'phrase': PHRASE, 'phrase_confirmation': PHRASE, 'hote': 'essai-01a',
                                             'destination': {'type': 'local', 'chemin': str(cible)}}, headers=H)
        assert r.status_code == 200, r.text
        assert PHRASE not in r.text
        r = c.post('/api/v1/appbackup/run', json={}, headers=H).json()
        assert r['ok'] is True, r
        f = cible / r['nom']
        assert f.is_file() and r['nom'].startswith('essai-essai-01a-') and r['nom'].endswith('-v1.2.0.kbak')
        e, m = kbak.ouvrir(str(f), PHRASE, str(tmp_path / 'lu'))        # lu par le coeur ksocle.kbak
        assert e['app'] == 'essai' and any(x['chemin'].endswith('essai.sqlite') for x in m['elements'])
        c.delete('/api/v1/access/local/compte-test', headers=H)
        up = c.post('/api/v1/appbackup/restore/upload', content=f.read_bytes(),
                    headers={**H, 'Content-Type': 'application/octet-stream', 'X-Nom-Fichier': r['nom']}).json()
        assert up['compatible']['ok'], up
        x = c.post('/api/v1/appbackup/restore/preview', json={'id': up['id'], 'passphrase': 'pas-la-bonne-phrase'},
                   headers=H)
        assert x.status_code == 422 and x.json()['key'] == 'appbackup.dechiffrement'
        x = c.post('/api/v1/appbackup/restore/preview', json={'id': up['id'], 'passphrase': PHRASE}, headers=H)
        assert x.status_code == 200, x.text
        assert c.post('/api/v1/appbackup/restore/apply', json={'id': up['id']}, headers=H).json()['redemarrage']
    socle.stock.fermer()
    app, socle = _demarrer(d)
    try:
        assert 'compte-test' in str(socle.acces.lister_locaux())     # compte supprimé après la sauvegarde : revenu
        assert socle.sauvegarde.etat()['derniere_restauration']['fichier'] == r['nom']
        assert socle.audit.verifier()['ok'] is True
    finally:
        socle.stock.fermer()
