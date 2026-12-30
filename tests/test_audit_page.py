# SPDX-License-Identifier: AGPL-3.0-or-later
"""Journal d'audit (web/socle/socle.js) : l'objet et le détail écrits par l'appli elle-même suivent la langue de l'interface
(window.SOCLE.audit, par action) ; tout autre texte, saisi par un utilisateur, est affiché tel quel et échappé."""
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

import ksocle

SOURCE = (Path(ksocle.chemin_web()) / 'socle' / 'socle.js').read_text(encoding='utf-8')
NODE = shutil.which('node')


@pytest.mark.skipif(not NODE, reason='node absent')
def test_objet_du_journal_traduit_par_action():
    m = re.search(r'^const texteAudit = .*?^};$', SOURCE, re.M | re.S)
    assert m, 'texteAudit absent de socle.js'
    js = """
      let SOCLE = { appli: 'essai' };
      %s
      const e = (action, objet, detail) => ({ action, objet, detail });
      const lire = x => [texteAudit(x, 'objet'), texteAudit(x, 'detail')];
      const avant = lire(e('storage.revision', 'révision 1', 'vu'));
      SOCLE.audit = { 'storage.revision': (x, champ) => champ === 'objet' ? x.replace(/^révision (\\d+)$/, 'revision $1') : x };
      console.log(JSON.stringify([avant, lire(e('storage.revision', 'révision 1', { cible: 'révision 2' })),
        lire(e('account.create', 'révision 1', null)), lire(e('storage.revision', '', undefined)), lire(e('constructor', 'révision 1', ''))]));
    """ % m.group(0)
    r = subprocess.run([NODE, '-e', js], capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr
    avant, traduit, saisi, vide, herite = json.loads(r.stdout)
    assert avant == ['révision 1', 'vu']                                # appli sans table : rien ne change
    assert traduit == ['revision 1', {'cible': 'révision 2'}]           # le détail structuré n'est jamais touché
    assert saisi[0] == 'révision 1'                                     # autre action : nom saisi, laissé tel quel
    assert vide[0] == '' and herite[0] == 'révision 1'


def test_objet_du_journal_toujours_echappe():
    assert "${esc(texteAudit(e, 'objet'))} ${detail(texteAudit(e, 'detail'))}" in SOURCE
    assert '${esc(e.objet)}' not in SOURCE
