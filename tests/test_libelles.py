# SPDX-License-Identifier: AGPL-3.0-or-later
"""« Code de premier accès » / « First access code » : un seul nom, le même à la console, dans l'assistant et dans les messages."""
import re
from pathlib import Path

import ksocle
from ksocle.admin.messages import MESSAGES

ANCIEN = re.compile(r"enr[ôo]lement|enroll?ment", re.I)
P = Path(ksocle.__file__).parent


def test_aucun_ancien_libelle_dans_les_catalogues():
    vus = [(k, x) for k, v in MESSAGES.items() for x in v if ANCIEN.search(x)]
    for f in P.glob('web/**/*.js'):
        for m in re.finditer(r"""^\s*["']([\w.]+)["']: (["'])(.*?)\2,?$""", f.read_text(encoding='utf-8'), re.M):
            if ANCIEN.search(m[3]):
                vus.append((f.name, m[1], m[3]))
    page = (P / 'page_setup/generer.py').read_text(encoding='utf-8')
    assert not vus and not ANCIEN.search(page)
    assert MESSAGES['enrol.code_faux'][0].startswith('Code de premier accès') and 'first access code' in MESSAGES['enrol.code_faux'][1]


def test_commande_et_journal():
    for f in ('admin/ctl.py', 'admin/acces.py', 'appliance/ctl.py'):
        t = (P / f).read_text(encoding='utf-8').lower()
        assert 'code de premier accès / first access code' in t and 'enrolment code' not in t, f
    assert 'enroll-code' in (P / 'admin/ctl.py').read_text(encoding='utf-8')          # nom de la commande gardé
