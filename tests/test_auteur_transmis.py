# SPDX-License-Identifier: AGPL-3.0-or-later
"""Journal du moteur root : le nom reçu de l'application n'est jamais donné pour vérifié (mot de passe de l'appliance commun)."""
import ast
import inspect
import re
import sys

import pytest

from ksocle import appliance

m = None


@pytest.fixture(autouse=True)
def moteur(monkeypatch):
    global m
    monkeypatch.setattr(appliance, '_declaration', None)
    appliance.declarer(nom='essai', uid=973, depot='org/essai')
    monkeypatch.delitem(sys.modules, 'ksocle.appliance.moteur', raising=False)
    from ksocle.appliance import moteur as m
    yield
    sys.modules.pop('ksocle.appliance.moteur', None)
    if hasattr(appliance, 'moteur'):
        del appliance.moteur


def test_texte():
    assert m._transmis('ca;role\n', True) == "mot de passe de l'appliance confirmé, nom transmis par l'application : ca_role_"
    assert m._transmis('carole') == "nom transmis par l'application : carole"
    assert m.verificateur.secret_partage is True


def test_journal_de_l_acquittement(monkeypatch):
    dits = []
    monkeypatch.setattr(m, 'alertes', lambda: {'x': {'niveau': 'danger'}})
    monkeypatch.setattr(m, 'ecrire_json', lambda *a, **k: None)
    monkeypatch.setattr(m, 'journal', lambda t, *a: dits.append(t))
    monkeypatch.setattr(m, 'serialise', lambda *a: __import__('contextlib').nullcontext())
    m.lever_alerte('x', 'carole', True)
    assert dits == ["socle x acquittée (mot de passe de l'appliance confirmé, nom transmis par l'application : carole)"]


def test_aucun_par_untel_dans_le_journal():
    src = inspect.getsource(m)
    assert not [ast.unparse(n) for n in ast.walk(ast.parse(src)) if isinstance(n, ast.JoinedStr) and re.search(r'par \{_auteur', ast.unparse(n))]


def test_traduit():
    fr = f"changé depuis l'interface ({m._transmis('carole', True)})"
    en = [re.sub(a, b, fr) for a, b in next(v for v in vars(m).values() if isinstance(v, (list, tuple)) and v and isinstance(v[0], tuple)
                                            and any("changé depuis" in str(x[0]) for x in v)) if re.fullmatch(a, fr)]
    assert en and en[0] == 'changed from the interface (appliance password confirmed, name given by the application: carole)'


def test_page_dit_nom_non_verifie():
    """Bandeau « accès ouvert » et versions de la configuration : phrase de root raccourcie, dans les deux langues."""
    import json
    import shutil
    import subprocess
    from pathlib import Path

    import ksocle
    if not shutil.which('node'):
        pytest.skip('node absent')
    js = (Path(ksocle.chemin_web()) / 'appliance/immuable.js').read_text()
    i = js.index('const imAuteur')
    fonctions = js[i:js.index('\n', js.index('const imAccesEtat', i))]
    entrees = [m._transmis('carole', True), 'appliance password confirmed, name given by the application: carole', 'console', None]
    p = subprocess.run(['node', '-e', f"const t = (c, v) => c + ':' + v.p, imDate = x => x;\n{fonctions}\n"
                        f"console.log(JSON.stringify([...{json.dumps(entrees)}.map(imAuteur), imAccesEtat({{ permanent: true, par: {json.dumps(entrees[0])} }})]))"],
                       capture_output=True, text=True)
    assert p.returncode == 0, p.stderr
    assert json.loads(p.stdout) == ['im.nom_transmis:carole'] * 2 + ['console', '', 'im.acces_permanent:im.nom_transmis:carole']
