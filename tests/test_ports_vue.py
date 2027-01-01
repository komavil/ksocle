# SPDX-License-Identifier: AGPL-3.0-or-later
"""Page Ports : sur une appliance, le schéma « appliance » s'ouvre avec sa phrase ; ailleurs, rien ne change. ports-view.js joué sous node."""
import json
import shutil
import subprocess
from pathlib import Path

import pytest

from ksocle.ports import schema

VUE = Path(schema.__file__).resolve().parents[1] / 'web' / 'ports-view.js'


def donnees(**plus):
    noeuds = [{'id': 'a', 'col': 0, 'row': 0, 'label': 'a', 'icon': 'serveur'}, {'id': 'b', 'col': 1, 'row': 0, 'label': 'b', 'icon': 'serveur'}]
    lien = [{'from': 'a', 'to': 'b', 'port': '443', 'proto': 'tcp', 'flow': 'web'}]
    return {'id': 'essai', 'name': 'essai', 'intro': {'fr': 'derrière un proxy', 'en': 'behind a proxy'}, **plus,
            'flows': [{'id': 'web', 'src': 'a', 'dst': 'b', 'port': '443', 'proto': 'TCP', 'required': True}],
            'deployments': [{'id': i, 'title': t, 'nodes': noeuds, 'links': lien} for i, t in (('docker', 'Docker'), ('appliance', 'Appliance'))]}


def rendu(d, *args):
    """(phrase, onglet choisi, schéma montré)"""
    js = f"""
const P = require({json.dumps(str(VUE))}), toile = {{ setAttribute(k, v) {{ this[k] = v; }} }}, copier = {{ addEventListener() {{}} }};
const el = {{ classList: {{ add() {{}}, remove() {{}} }}, querySelectorAll: () => [],
  querySelector: s => s === '.psv-canvas' ? toile : s === '.psv-copy' ? copier : {{ style: {{}} }} }};
P.render(el, {json.dumps(schema.module_ui(d, css_externe=True))}, ...{json.dumps(args)});
const h = el.innerHTML;
console.log(JSON.stringify([h.match(/psv-intro">([^<]*)/)[1], h.match(/aria-selected="true">([^<]*)/)[1], toile['aria-label']]));
"""
    p = subprocess.run(['node', '-e', js], capture_output=True, text=True, timeout=30)
    assert p.returncode == 0, p.stderr
    return json.loads(p.stdout)


@pytest.mark.skipif(not shutil.which('node'), reason='node absent')
def test_schema_et_phrase_de_l_appliance():
    d = donnees(intro_appliance={'fr': 'HTTPS sur 443', 'en': 'HTTPS on 443'})
    assert rendu(d, 'fr', 'dark', {'appliance': True}) == ['HTTPS sur 443', 'Appliance', 'Appliance']
    assert rendu(d, 'en', 'dark', {'appliance': True})[0] == 'HTTPS on 443'
    for a in (('fr', 'dark'), ('fr', 'dark', {'appliance': False})):
        assert rendu(d, *a) == ['derrière un proxy', 'Docker', 'Docker']


@pytest.mark.skipif(not shutil.which('node'), reason='node absent')
def test_appliance_sans_schema_ni_phrase_propres():
    d = donnees()
    d['deployments'].pop()
    d['deployments'].append({**d['deployments'][0], 'id': 'autre', 'title': 'Autre'})
    assert rendu(d, 'fr', 'dark', {'appliance': True}) == ['derrière un proxy', 'Docker', 'Docker']
    assert 'intro_appliance' not in schema.module_ui(d)['fr']
