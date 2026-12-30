# SPDX-License-Identifier: AGPL-3.0-or-later
"""Erreur fatale déclarée au journal du système (ksocle/demarrage.py) : causes reconnues, format de la ligne, et surtout tout
ce qui ne doit PAS être déclaré (une bonne version serait rejetée)."""
import errno
import logging
import os
import socket
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

from ksocle import demarrage as D
from ksocle.admin.reprise import RepriseErreur
from ksocle.aide import ErreurAide

ICI = Path(__file__).resolve().parents[1]


@pytest.fixture
def journal(tmp_path, monkeypatch):
    p = str(tmp_path / 'j')
    s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    s.bind(p)
    s.settimeout(0.2)
    monkeypatch.setattr(D, 'PRISE', p)
    monkeypatch.setenv('INVOCATION_ID', 'x')

    def lire():
        out = []
        while True:
            try:
                out.append(dict(l.split('=', 1) for l in s.recv(65536).decode().splitlines()))
            except TimeoutError:
                return out
    yield lire
    s.close()


def _sql(f):
    try:
        f()
    except sqlite3.Error as e:
        return e
    raise AssertionError


def _occupee(tmp_path):
    a, b = (sqlite3.connect(tmp_path / 'o.db', isolation_level=None, timeout=0) for _ in range(2))
    a.execute('CREATE TABLE t(x)')
    a.execute('BEGIN IMMEDIATE')
    return _sql(lambda: b.execute('INSERT INTO t VALUES(1)'))


def test_causes_reconnues(tmp_path):
    (tmp_path / 'x.db').write_bytes(b'pas une base' * 200)
    assert D.cause_de(_sql(lambda: sqlite3.connect(tmp_path / 'x.db').execute('SELECT * FROM t'))) == 'base'
    assert D.cause_de(_sql(lambda: sqlite3.connect(tmp_path / 'non/x.db'))) == 'base'
    assert D.cause_de(_sql(lambda: sqlite3.connect(':memory:').execute('SELECT c FROM absente'))) == 'migration'
    assert D.cause_de(OSError(errno.EADDRINUSE, 'x')) == 'port'
    assert D.cause_de(RepriseErreur('x')) == 'migration' and D.cause_de(ErreurAide('k', 'm')) == 'configuration'
    e = RuntimeError('enveloppe')
    e.__cause__ = D.ErreurFatale('configuration')
    assert D.cause_de(e) == 'configuration'


def test_erreurs_passageres_ou_inconnues_jamais_fatales(tmp_path, journal):
    for e in (_occupee(tmp_path), OSError(errno.ECONNREFUSED, 'x'), OSError(errno.ENOSPC, 'x'), KeyError('x'), None, ValueError('fatal')):
        assert D.cause_de(e) is None
        if e:
            D.declarer(e)
    assert journal() == []


def test_ligne_du_journal(journal):
    assert D.fatale('base', 'x\nMESSAGE_ID=faux\x00  y')
    l, = journal()
    assert l['MESSAGE_ID'] == D.MESSAGE_ID == '9e490e39207e4fce9a457c8f1fdabc54' and l['PRIORITY'] == '2' and l['SOCLE_CAUSE'] == 'base'
    assert l['MESSAGE'].startswith('base illisible (x MESSAGE_ID=faux')
    with pytest.raises(KeyError):
        D.fatale('autre')


def test_hors_systemd_rien(journal, monkeypatch):
    monkeypatch.delenv('INVOCATION_ID')
    assert D.fatale('base') is False and journal() == []


def test_journal_absent_ne_leve_pas(monkeypatch, tmp_path):
    monkeypatch.setenv('INVOCATION_ID', 'x')
    monkeypatch.setattr(D, 'PRISE', str(tmp_path / 'absent'))
    assert D.fatale('port') is False


def test_processus_arrete_par_l_erreur(journal):
    code = ("from ksocle.admin import Appli; from ksocle import demarrage as D; import sys, sqlite3, logging, threading; D.PRISE = sys.argv[1]\n"
            "Appli.depuis_env('demo', '0.0.1-alpha')\n"
            # erreurs d'une bonne version : tâche de fond, requête, texte alarmant
            "t = threading.Thread(target=lambda: sqlite3.connect(':memory:').execute('SELECT c FROM t')); t.start(); t.join()\n"
            "logging.getLogger('uvicorn.error').error('Exception in ASGI application', exc_info=OSError(98, 'x'))\n"
            "logging.getLogger('uvicorn.error').error('fatal: database corrupt')\n"
            "if sys.argv[2] == 'meurt': raise sqlite3.connect('/non/x.db')\n")
    for mode, n in (('vit', 0), ('meurt', 1)):
        r = subprocess.run([sys.executable, '-c', code, D.PRISE, mode], cwd=ICI, env=os.environ | {'PYTHONPATH': str(ICI)}, capture_output=True, text=True)
        assert (r.returncode != 0) is bool(n)
        l = journal()
        assert len(l) == n and all(x['SOCLE_CAUSE'] == 'base' for x in l), (l, r.stderr)


def test_port_deja_pris_sous_uvicorn(journal):
    s = socket.create_server(('127.0.0.1', 0))
    code = ("from ksocle.admin import Appli; from ksocle import demarrage as D; import sys, uvicorn; D.PRISE = sys.argv[1]\n"
            "Appli.depuis_env('demo', '0.0.1-alpha')\n"
            "async def app(scope, receive, send): pass\n"
            "uvicorn.run(app, host='127.0.0.1', port=int(sys.argv[2]), lifespan='off')\n")
    r = subprocess.run([sys.executable, '-c', code, D.PRISE, str(s.getsockname()[1])], cwd=ICI, env=os.environ | {'PYTHONPATH': str(ICI)},
                       capture_output=True, text=True, timeout=60)
    s.close()
    assert r.returncode != 0 and [x['SOCLE_CAUSE'] for x in journal()] == ['port'], r.stderr


def test_socle_construit_pendant_le_lifespan(journal, tmp_path):
    from ksocle.admin import Appli, Socle
    (tmp_path / 'demo.sqlite').write_bytes(b'pas une base' * 500)
    with pytest.raises(sqlite3.Error):
        Socle(Appli(nom='demo', version='1', donnees=tmp_path, base=tmp_path / 'demo.sqlite'))
    assert [x['SOCLE_CAUSE'] for x in journal()] == ['base']


def test_filtre_ne_retient_rien():
    r = logging.LogRecord('uvicorn.error', 40, 'x', 1, 'texte', (), None)
    assert D._PortPris().filter(r) is True
