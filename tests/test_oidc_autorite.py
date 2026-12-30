# SPDX-License-Identifier: AGPL-3.0-or-later
"""Autorité de certification privée du fournisseur OIDC (`ca_pem`) : vrai serveur TLS, aucun transport simulé."""
import datetime
import http.server
import json
import ssl
import threading

import pytest

pytest.importorskip('fastapi')
jwt = pytest.importorskip('jwt')
x509 = pytest.importorskip('cryptography.x509')

from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from cryptography.x509.oid import NameOID  # noqa: E402

from ksocle.admin import Appli, Socle  # noqa: E402
from ksocle.admin.acces import Identite  # noqa: E402
from ksocle.admin.messages import Refus  # noqa: E402


def _nom(cn):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _pem(c):
    return c.public_bytes(serialization.Encoding.PEM).decode()


def _cle_pem(k):
    return k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()


def _autorite(cn='autorite interne'):
    k, now = ec.generate_private_key(ec.SECP256R1()), datetime.datetime.now(datetime.timezone.utc)
    ski = x509.SubjectKeyIdentifier.from_public_key(k.public_key())
    usage = x509.KeyUsage(False, False, False, False, False, True, True, False, False)
    c = (x509.CertificateBuilder().subject_name(_nom(cn)).issuer_name(_nom(cn)).public_key(k.public_key())
         .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(1)).not_valid_after(now + datetime.timedelta(2))
         .add_extension(x509.BasicConstraints(True, 0), True).add_extension(usage, True).add_extension(ski, False)
         .sign(k, hashes.SHA256()))
    return k, c


@pytest.fixture(scope='module')
def fournisseur(tmp_path_factory):
    ka, ca = _autorite()
    k, now = ec.generate_private_key(ec.SECP256R1()), datetime.datetime.now(datetime.timezone.utc)
    c = (x509.CertificateBuilder().subject_name(_nom('localhost')).issuer_name(ca.subject).public_key(k.public_key())
         .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(1)).not_valid_after(now + datetime.timedelta(2))
         .add_extension(x509.SubjectAlternativeName([x509.DNSName('localhost')]), False)
         .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ka.public_key()), False).sign(ka, hashes.SHA256()))
    d = tmp_path_factory.mktemp('tls')
    (d / 'c.pem').write_text(_pem(c) + _cle_pem(k))
    recus, jwk = [], json.loads(jwt.algorithms.ECAlgorithm.to_jwk(k.public_key())) | {'kid': 'k1', 'use': 'sig'}

    class F(http.server.BaseHTTPRequestHandler):
        def _rendre(self):
            recus.append((self.command, self.path))
            b = f'https://{self.headers["Host"]}'
            corps = json.dumps({'issuer': b, 'authorization_endpoint': b + '/auth', 'token_endpoint': b + '/token', 'jwks_uri': b + '/jwks',
                                'keys': [jwk]}).encode()
            self.rfile.read(int(self.headers.get('Content-Length') or 0))
            self.send_response(200)
            self.send_header('Content-Length', str(len(corps)))
            self.end_headers()
            self.wfile.write(corps)
        do_GET = do_POST = _rendre

        def log_message(self, *a):
            pass

    srv = http.server.ThreadingHTTPServer(('127.0.0.1', 0), F)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(d / 'c.pem')
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield {'port': srv.server_address[1], 'ca': _pem(ca), 'cle_ca': _cle_pem(ka), 'recus': recus}
    srv.shutdown()


def _socle(dossier):
    dossier.mkdir(exist_ok=True)
    return Socle(Appli('essai', '1.0.0', dossier, dossier / 'e.db'))


@pytest.fixture
def s(tmp_path):
    return _socle(tmp_path / 'a')


def _reglage(f, hote='localhost', **k):
    return {'emetteur': f'https://{hote}:{f["port"]}', 'client_id': 'essai', 'secret': 'secret-oidc', 'groupes_admin': ['admins'],
            'url_publique': 'https://essai.exemple.lan', 'actif': True, **k}


def test_toutes_les_lectures_passent_par_l_autorite(s, fournisseur):
    s.acces.poser_oidc(_reglage(fournisseur, ca_pem=fournisseur['ca'].replace('\n', '\r\n')))
    assert s.acces.oidc_tester()['ok']
    fournisseur['recus'].clear()
    assert s.acces._requete('POST', f'https://localhost:{fournisseur["port"]}/token', data={'code': 'x'})[0] == 200
    assert fournisseur['recus'] == [('POST', '/token')]
    assert s.acces.oidc_cfg()['ca_pem'] == fournisseur['ca'].strip()


@pytest.mark.parametrize('cas', ['sans', 'autre', 'nom'])
def test_verification_jamais_levee(s, fournisseur, cas):
    """Sans l'autorité, avec une autre, ou pour un autre nom que celui du certificat : rien n'est envoyé."""
    ca = {'sans': '', 'autre': _pem(_autorite('autre')[1]), 'nom': fournisseur['ca']}[cas]
    s.acces.poser_oidc(_reglage(fournisseur, hote='127.0.0.1' if cas == 'nom' else 'localhost', ca_pem=ca))
    fournisseur['recus'].clear()
    with pytest.raises(Refus) as e:
        s.acces.oidc_tester()
    assert e.value.cle == 'acces.oidc_injoignable' and fournisseur['recus'] == []


def test_pem_controle(s, fournisseur):
    ca = fournisseur['ca']
    for faux in ('texte', '-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----', fournisseur['cle_ca'], ca + fournisseur['cle_ca'], 'é' + ca):
        with pytest.raises(Refus) as e:
            s.acces.poser_oidc({'ca_pem': faux})
        assert e.value.cle == 'acces.oidc_pem', faux[:30]
    for faux in (ca * 60, None, ['x']):
        with pytest.raises(Refus) as e:
            s.acces.poser_oidc({'ca_pem': faux})
        assert e.value.cle == 'champ.texte'
    assert s.acces.oidc_cfg()['ca_pem'] == ''


def test_secret_jamais_envoye_sous_une_autre_autorite(s, fournisseur):
    s.acces.poser_oidc(_reglage(fournisseur, ca_pem=fournisseur['ca']))
    s.acces.poser_oidc({'ca_pem': fournisseur['ca'], 'nom_affiche': 'Entreprise'})
    for ca in ('', _pem(_autorite('autre')[1])):
        with pytest.raises(Refus) as e:
            s.acces.poser_oidc({'ca_pem': ca})
        assert e.value.cle == 'acces.oidc_secret_cible'
    assert s.acces.lire_secret('oidc-client-secret') == 'secret-oidc' and s.acces.oidc_cfg()['ca_pem']
    s.acces.poser_oidc({'ca_pem': '', 'secret': 'nouveau'})
    assert s.acces.lire_secret('oidc-client-secret') == 'nouveau'
    s.acces.poser_oidc({'ca_pem': fournisseur['ca'], 'actif': False})
    assert not s.acces.lire_secret('oidc-client-secret')


def test_configuration_exportee_et_reprise(s, fournisseur, tmp_path):
    from ksocle.admin import reprise
    s.acces.poser_oidc(_reglage(fournisseur, ca_pem=fournisseur['ca']))
    b, phrase = _socle(tmp_path / 'b'), 'phrase-de-passe-longue'
    b.config.appliquer(b.config.apercu(s.config.exporter(phrase), phrase)['id'], Identite('chef', 'admin', 'local'), '')
    assert b.acces.oidc_cfg() == s.acces.oidc_cfg() and b.acces.oidc_tester()['ok']
    assert reprise.oidc({'ca_pem': 'x'})['ca_pem'] == 'x' and reprise.oidc({})['ca_pem'] == ''
