"""Arrêt du service avec une page web ouverte (D28) : vrai uvicorn, vrai TLS, client qui ne répond pas à la fermeture."""
import os
import signal
import socket
import ssl
import subprocess
import sys
import time

import pytest

pytest.importorskip("uvicorn")
RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
APP = '''
import asyncio
async def app(scope, receive, send):
    if scope["type"] != "http":
        return
    if scope["path"] == "/lent":
        await asyncio.sleep(2)
    await send({"type": "http.response.start", "status": 200, "headers": [(b"content-length", b"4")]})
    await send({"type": "http.response.body", "body": b"fini"})
'''


@pytest.fixture
def service(tmp_path):
    (tmp_path / "essai_app.py").write_text(APP)
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-subj", "/CN=essai",
                    "-days", "1", "-keyout", tmp_path / "k.pem", "-out", tmp_path / "c.pem"], check=True, capture_output=True)
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    lances = []

    def lancer(module="ksocle.serveur", delai=8):
        p = subprocess.Popen([sys.executable, "-m", module, "essai_app:app", "--host", "127.0.0.1", "--port", str(port), "--no-server-header",
                              "--ssl-certfile", str(tmp_path / "c.pem"), "--ssl-keyfile", str(tmp_path / "k.pem"), "--lifespan", "off",
                              "--timeout-graceful-shutdown", str(delai)], cwd=tmp_path, env=os.environ | {"PYTHONPATH": f"{tmp_path}:{RACINE}"},
                             stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
        lances.append(p)
        return p, port
    yield lancer
    for p in lances:
        p.kill()
        p.communicate()


def _ouvrir(port):
    c = ssl.create_default_context()
    c.check_hostname, c.verify_mode = False, ssl.CERT_NONE
    for _ in range(300):
        try:
            return c.wrap_socket(socket.create_connection(("127.0.0.1", port), timeout=10))
        except ConnectionRefusedError:
            time.sleep(0.05)
    raise AssertionError("service jamais prêt")


def _demander(s, chemin):
    s.sendall(f"GET {chemin} HTTP/1.1\r\nHost: essai\r\n\r\n".encode())


def _arreter(p):
    t = time.monotonic()
    p.send_signal(signal.SIGTERM)
    p.wait(30)
    return time.monotonic() - t


def test_page_ouverte_n_allonge_pas_l_arret(service):
    p, port = service()
    s = _ouvrir(port)
    _demander(s, "/")
    assert s.recv(4096).startswith(b"HTTP/1.1 200")
    assert _arreter(p) < 4
    assert "timeout graceful shutdown exceeded" not in p.stderr.read()


def test_requete_en_cours_menee_a_son_terme(service):
    p, port = service()
    s = _ouvrir(port)
    _demander(s, "/lent")
    time.sleep(0.5)
    p.send_signal(signal.SIGTERM)
    recu = b""
    while not recu.endswith(b"fini"):
        d = s.recv(4096)
        assert d, recu
        recu += d
    assert recu.startswith(b"HTTP/1.1 200")
    p.wait(6)
    assert "timeout graceful shutdown exceeded" not in p.stderr.read()


def test_lancer_rend_3_si_le_service_ne_demarre_pas(tmp_path):
    """Comme uvicorn.run : code 3, pour que systemd relance."""
    code = ("from ksocle import serveur\n"
            "async def app(scope, receive, send):\n    raise OSError('base illisible')\n"
            "serveur.lancer(app, host='127.0.0.1', port=0, lifespan='on', log_level='critical')\n")
    p = subprocess.run([sys.executable, "-c", code], env=os.environ | {"PYTHONPATH": RACINE}, timeout=30)
    assert p.returncode == 3
