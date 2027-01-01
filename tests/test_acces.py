# SPDX-License-Identifier: AGPL-3.0-or-later
"""ksocle.acces : TOTP (vecteurs de la RFC 6238, SHA-1), anti-rejeu, URI otpauth, QR code, code de premier accès."""
import base64
import os
import re

import pytest

from ksocle import acces

RFC = base64.b32encode(b'12345678901234567890').decode()


@pytest.mark.parametrize('t,code', [(59, '287082'), (1111111109, '081804'), (1111111111, '050471'),
                                    (1234567890, '005924'), (2000000000, '279037'), (20000000000, '353130')])
def test_rfc6238(t, code):
    assert acces.totp_code(RFC, t) == code          # 6 derniers chiffres des vecteurs à 8 chiffres de la RFC


def test_verifier_derive_et_rejeu():
    s = acces.totp_secret()
    assert re.fullmatch(r'[A-Z2-7]{32}', s)
    t = 1_800_000_000
    assert acces.totp_verifier(s, acces.totp_code(s, t - 30), t=t)
    assert not acces.totp_verifier(s, acces.totp_code(s, t - 90), t=t)
    assert not acces.totp_verifier(s, '12345', t=t) and not acces.totp_verifier(None, '123456', t=t)
    r = acces.AntiRejeu()
    c = acces.totp_code(s, t)
    assert acces.totp_verifier(s, c, t=t, rejeu=r, cle='admin')
    assert not acces.totp_verifier(s, c, t=t, rejeu=r, cle='admin')
    assert acces.totp_verifier(s, c, t=t, rejeu=r, cle='autre')


def test_uri_qr_bloc():
    s = acces.totp_secret()
    u = acces.totp_uri(s, 'kbmc-admin', 'kbmc', 'kbmc-01a')
    assert u.startswith('otpauth://totp/kbmc%20%28kbmc-01a%29%3Akbmc-admin?secret=') and '&issuer=kbmc&' in u
    with pytest.raises(ValueError):
        acces.totp_uri('pas-un-secret', 'a', 'b')
    pytest.importorskip('qrcode')
    b = acces.bloc_totp(s, 'kbmc-admin', 'kbmc', 'h')
    assert b['qr_svg'].startswith('<svg') and b['otpauth'].startswith('otpauth://')
    assert b['secret_groupe'].replace(' ', '') == s and len(b['secret_groupe'].split()[0]) == 4


def test_code_enrolement(tmp_path):
    c = acces.code_enrolement(str(tmp_path))
    assert acces.CODE_RE.match(c)
    assert oct(os.stat(tmp_path / 'enroll-code').st_mode & 0o777) == '0o600'
    assert acces.code_enrolement(str(tmp_path)) == c
    assert acces.code_correct(c.lower().replace('-', ' '), c) and not acces.code_correct('0000', c)
    assert acces.code_enrolement(str(tmp_path), renouveler=True) != c
    acces.effacer_code(str(tmp_path))
    assert acces.code_enrolement(str(tmp_path), creer=False) is None


def test_regles_comptes():
    assert acces.identifiant_valide('kbmc-admin') and not acces.identifiant_valide('Admin')
    assert not acces.identifiant_valide('a.b') and acces.mdp_valide('x' * 12) and not acces.mdp_valide('x' * 11)
