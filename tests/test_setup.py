# SPDX-License-Identifier: AGPL-3.0-or-later
"""Fichier de setup : mêmes verdicts dans la page et dans l'appliance (corpus commun), fichiers piégés, lecture du volume,
secrets jamais en clair ; page ouverte en file:// dans Chromium et dans Firefox, sans aucun accès réseau."""
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from ksocle import setup

ICI = Path(__file__).resolve().parent
PAGE = ICI.parent / 'ksocle/page_setup'
CORPUS = json.loads((ICI / 'donnees/setup-corpus.json').read_text())
MDP, PHRASE, JETON = 'motdepasse-exemple', 'une phrase de passe', 'jeton-tres-secret'
SVG = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16"><path d="M2 2h12v12H2z" fill="#0072a3"/></svg>'

sys.path.insert(0, str(ICI))
from navigateur import Firefox  # noqa: E402


def generer():
    s = importlib.util.spec_from_file_location('generer', PAGE / 'generer.py')
    m = importlib.util.module_from_spec(s)
    s.loader.exec_module(m)
    return m


@pytest.fixture(scope='module')
def page(tmp_path_factory):
    d = tmp_path_factory.mktemp('page')
    (d / 'l.svg').write_text(SVG)
    plus = [{**p, 'fr': p['cle'], 'en': p['cle']} for p in CORPUS['plus']]
    (d / 'setup.json').write_text(json.dumps({'appli': 'essai', 'label': 'ESSAI', 'logo': ['l.svg'] * 3, 'plus': plus}))
    f = d / 'essai-setup.html'
    f.write_text(generer().page(d / 'setup.json', '0.0.1-alpha'), encoding='utf-8')
    return f


def doc(d):
    return {'format': 'essai-setup', 'version': 1, **d}


# ------------------------------------------------------------------------------------------------- règles
@pytest.mark.parametrize('cas', CORPUS['cas'], ids=lambda c: c['nom'])
def test_corpus_commun(cas):
    if cas['valide']:
        assert setup.valider(doc(cas['doc']), 'essai', CORPUS['plus']) and setup.proprietes(doc(cas['doc']), 'essai', None, CORPUS['plus']) is not None
    else:
        with pytest.raises(setup.SetupErreur) as e:
            setup.valider(doc(cas['doc']), 'essai', CORPUS['plus'])
        assert e.value.texte('fr') and not re.search('[éèàç«]', re.sub(r'^\S*', '', e.value.texte('en')))


@pytest.mark.parametrize('texte', [
    '', '[]', 'x', '{"format": "essai-setup", "version": 1, "version": 1}', 'format: a\nformat: b\n', 'a: &x [1]\nb: *x\n', 'a: &x {b: 1}\nc:\n  <<: *x\n',
    '!!python/object/apply:os.system [id]\n', 'a: !!python/name:os.system\n', '{' * 5000, '[' * 50000, 'a: ' + '[' * 20000, '\0', '{"a": "\ud800"}', '? [a]\n: b\n', '{"a":' * 3000,
    'format: autre-setup\nversion: 1\n', 'format: essai-setup\nversion: 2\n', 'format: essai-setup\nversion: true\n', 'format: essai-setup\nversion: 1\n1: 2\n', 'x' * (setup.TAILLE_MAX + 1)])
def test_fichier_piege_ou_invalide_refuse(texte):
    with pytest.raises(setup.SetupErreur):
        setup.valider(setup.lire(texte), 'essai')


def test_types_yaml_1_2():
    assert setup.lire('a: yes\nb: 1:30\nc: 0777\nd: true\ne: 12\nf: 2026-01-01\ng: ~\n') == {
        'a': 'yes', 'b': '1:30', 'c': '0777', 'd': True, 'e': 12, 'f': '2026-01-01', 'g': None}


def test_reponse_a_l_installateur():
    i = lambda **k: setup.installation(doc({'install': k}))      # noqa: E731
    assert setup.installation(doc({})) is None and i(unattended=False) is None
    assert i(unattended=True) == {'langue': 'fr'}
    assert i(unattended=True, system_disk='A1', data_disk='partition', erase=True, keep=False) == {
        'langue': 'fr', 'systeme': 'A1', 'donnees': 'partition', 'effacer': True}


# ------------------------------------------------------------------------------------------------- volume
@pytest.fixture
def volume(tmp_path, monkeypatch):
    """Volume simulé : mount pose un lien vers le dossier, comme si le support y était."""
    v = tmp_path / 'v'
    v.mkdir()
    vus = []

    def run(cmd, **k):
        vus.append(cmd)
        if cmd[0] == 'blkid':
            return subprocess.CompletedProcess(cmd, 0, '/dev/sr1\n' if cmd[-1] == 'LABEL=ESSAI-CFG' and cmd[0] == 'blkid' else '', '')
        if cmd[0] == 'mount':
            if cmd[2] != 'iso9660':
                return subprocess.CompletedProcess(cmd, 32, b'', b'')
            os.rmdir(cmd[-1])
            os.symlink(v, cmd[-1])
        if cmd[0] == 'umount':
            os.unlink(cmd[-1])
            os.mkdir(cmd[-1])
        return subprocess.CompletedProcess(cmd, 0, b'', b'')
    monkeypatch.setattr(setup.subprocess, 'run', run)
    return v, vus


def test_volume_lu_sans_execution_puis_demonte(volume):
    v, vus = volume
    assert setup.support('ESSAI', 'essai-setup') is None
    (v / 'essai-setup.yaml').write_text('\ufeffformat: essai-setup\nversion: 1\nsystem: {hostname: srv.exemple.fr}\n')
    vus.clear()
    d, p, source = setup.charger('essai', 'ESSAI')
    assert p == {'essai.hostname': 'srv', 'essai.domain': 'exemple.fr'} and '/dev/sr1' in source
    m = [c for c in vus if c[0] == 'mount'][-1]
    assert 'ro,nodev,nosuid,noexec' in m and vus[-1][0] == 'umount'


def test_volume_piege(volume, tmp_path):
    v, _ = volume
    (tmp_path / 'secret').write_text('format: essai-setup\nversion: 1\n')
    f = v / 'essai-setup.yaml'
    f.symlink_to(tmp_path / 'secret')
    assert setup.charger('essai', 'ESSAI') is None                   # lien : jamais suivi
    f.unlink()
    os.mkfifo(f)
    assert setup.charger('essai', 'ESSAI') is None                   # tube : le démarrage n'attend pas
    f.unlink()
    f.write_bytes(b'x' * (setup.TAILLE_MAX + 1))
    with pytest.raises(setup.SetupErreur):
        setup.charger('essai', 'ESSAI')
    f.write_bytes(b'\xff\xfe\x00')
    with pytest.raises(setup.SetupErreur):
        setup.charger('essai', 'ESSAI')


# ------------------------------------------------------------------------------------------------- page
def test_page_a_jour_et_reproductible(page):
    g = generer()
    assert (PAGE / 'page.wasm.sources').read_text().strip() == g.empreinte_sources(), 'generer.py --coeur à relancer'
    t = page.read_text()
    assert t == g.page(page.parent / 'setup.json', '0.0.1-alpha') and '@@' not in t.split('id="wasm"')[0]
    lic = (PAGE / 'LICENCES-TIERS.txt').read_text()
    assert 'jsonschema 0.' in lic and 'Copyright' in lic and not re.search(r'^\S+ \S+ : (None|.*GPL)', lic, re.M)
    csp = re.search(r'Content-Security-Policy" content="([^"]+)"', t)[1]
    assert "default-src 'none'" in csp and 'unsafe-inline' not in csp and 'http' not in csp and 'connect-src' not in csp
    for x in re.findall(r'https?://[^\s"\'<>\\)]+', re.sub(r'data:image/svg[^"]+', '', t.split('id="wasm"')[0] + t.split('id="wasm"')[1].split('</script>', 1)[1])):
        assert x.startswith(('https://json-schema.org/', 'http://www.w3.org/')), x


# remplit la page, chiffre un secret, enregistre le fichier et l'image ISO ; rend ce que la page montre
SCENARIO = f'''
const dors = (n) => new Promise((r) => setTimeout(r, n)), q = (s) => document.querySelector(s);
for (let i = 0; i < 200 && !document.body.dataset.pret; i++) await dors(50);
if (!document.body.dataset.pret) return q('#form').textContent;
const poser = (e, v) => {{ e.value = v; e.dispatchEvent(new Event('input')); e.dispatchEvent(new Event('change')); }};
const aller = (n) => document.querySelectorAll('#nav button')[n].click();
const ch = (c) => q(`[data-chemin="${{c}}"] input, [data-chemin="${{c}}"] select, [data-chemin="${{c}}"] textarea`);
poser(q('#lang'), 'fr'); q('#b-new').click();
poser(ch('system.hostname'), 'a b'); await dors(400);
const r = {{ faute: q('#errs').textContent, bloque: q('#b-save').disabled }};
poser(ch('system.hostname'), 'yes'); poser(ch('system.timezone'), 'Europe/Pariss'); await dors(400);
r.fuseau = q('#errs').textContent; poser(ch('system.timezone'), 'Europe/Paris');
aller(1); poser(ch('network.mode'), '"static"'); poser(ch('network.address'), '192.0.2.20/24'); poser(ch('network.gateway'), '192.0.2.254'); poser(ch('network.dns'), '192.0.2.53, 192.0.2.54');
aller(2); document.querySelectorAll('#form input[type=password]').forEach((e) => poser(e, {MDP!r}));
aller(4); poser(ch('options.exemple'), 'abc');
aller(5); poser(ch('secrets.jeton'), {JETON!r}); poser(ch('secrets.phrase'), {PHRASE!r}); q('#form button.pri').click(); await dors(400);
r.erreurs = q('#errs').textContent; r.etat = q('#etat').textContent; r.apercu = q('#apercu').textContent;
q('#b-save').click(); await dors(300); q('#b-iso').click(); await dors(300);
try {{ await fetch('http://127.0.0.1:9/'); r.reseau = 'ouvert'; }} catch (e) {{ r.reseau = 'fermé'; }}
aller(6); q('#b-licences').click(); await dors(300); r.licences = q('#form pre').textContent.length;
return r;
'''


def test_mot_de_passe_root_commun_a_toutes_les_appliances():
    """Même motif dans la page et dans l'appliance ; toujours chiffré ; les refus n'en montrent pas la valeur."""
    a, b = generer().SECRETS_COMMUNS, setup.SECRETS_COMMUNS
    assert [(x['cle'], x['motif'], x['secret']) for x in a] == [(x['cle'], x['motif'], x['secret']) for x in b]
    motif = b[0]['motif']
    assert re.search(motif, 'x' * 12) and re.search(motif, 'é' * 256)
    for v in ('x' * 11, 'x' * 257, 'x' * 12 + '\t'):
        assert not re.search(motif, v), repr(v)


def verifier_fichiers(r, texte, iso, tmp_path):
    assert 'Système › Nom de la machine' in r['faute'] and r['bloque'] is True and 'Fuseau horaire : inconnu' in r['fuseau']
    assert (r['erreurs'], r['etat'], r['reseau']) == ('', 'valide', 'fermé'), r
    assert texte.decode() == r['apercu'] and r['licences'] > 5000
    for x in (MDP, PHRASE, JETON):
        assert x.encode() not in texte and x not in r['apercu']
    d = setup.valider(setup.lire(texte.decode()), 'essai', CORPUS['plus'])
    p = setup.proprietes(d, 'essai', PHRASE, CORPUS['plus'])
    assert p == {'essai.hostname': 'yes', 'essai.timezone': 'Europe/Paris', 'essai.language': 'fr', 'essai.ip': '192.0.2.20/24', 'essai.gateway': '192.0.2.254',
                 'essai.dns': '192.0.2.53,192.0.2.54', 'essai.admin_user': 'essai-admin', 'essai.admin_hash': d['admin']['password_hash'],
                 'essai.exemple': 'abc', 'essai.jeton': JETON}
    from ksocle.confiance import verifier_mdp
    assert verifier_mdp(MDP, p['essai.admin_hash']) and not verifier_mdp('autre-mot-de-passe', p['essai.admin_hash'])
    with pytest.raises(setup.SetupErreur):
        setup.proprietes(d, 'essai', None, CORPUS['plus'])
    with pytest.raises(setup.SetupErreur):
        setup.proprietes(d, 'essai', PHRASE + 'x', CORPUS['plus'])
    # image ISO : étiquette vue par blkid, fichiers relus par un autre outil
    (tmp_path / 'x.iso').write_bytes(iso)
    blkid = shutil.which('blkid') or '/usr/sbin/blkid'
    s = subprocess.run([blkid, '-p', '-o', 'export', str(tmp_path / 'x.iso')], capture_output=True, text=True).stdout
    assert 'LABEL=ESSAI-CFG' in s and 'TYPE=iso9660' in s, s
    if shutil.which('xorriso'):
        subprocess.run(['xorriso', '-osirrox', 'on', '-indev', str(tmp_path / 'x.iso'), '-extract', '/', str(tmp_path / 'lu')], check=True, capture_output=True)
        assert (tmp_path / 'lu/essai-setup.yaml').read_bytes() == texte
        assert (tmp_path / 'lu/essai-setup.pass').read_text() == PHRASE + '\n'


def test_page_chromium(page, tmp_path):
    pw = pytest.importorskip('playwright.sync_api')
    with pw.sync_playwright() as p:
        n = p.chromium.launch()
        g = n.new_page(accept_downloads=True)
        vus, bruits, recus = [], [], []
        g.on('request', lambda x: vus.append(x.url))
        g.on('pageerror', lambda x: bruits.append(str(x)))
        g.on('download', recus.append)
        g.goto(page.as_uri())
        r = g.evaluate(f'(async () => {{ {SCENARIO} }})()')
        assert isinstance(r, dict), r
        assert not bruits and all(x.startswith(('file:', 'blob:', 'data:')) for x in vus), (bruits, vus)
        f = {x.suggested_filename: Path(x.path()).read_bytes() for x in recus}
        n.close()
    verifier_fichiers(r, f['essai-setup.yaml'], f['essai-setup.iso'], tmp_path)


@pytest.mark.skipif(not shutil.which('firefox'), reason='Firefox absent')
def test_page_firefox(page, tmp_path):
    f = Firefox(tmp_path)
    try:
        f.ouvrir(page.as_uri())
        r = f.js(SCENARIO)
        assert isinstance(r, dict), r
        texte, iso = f.recu('essai-setup.yaml'), f.recu('essai-setup.iso')
    finally:
        f.fermer()
    verifier_fichiers(r, texte, iso, tmp_path)


@pytest.mark.parametrize('empreinte', [True, False])
def test_compte_cree_depuis_l_empreinte_du_fichier(tmp_path, monkeypatch, empreinte):
    """Le compte initial s'ouvre avec le mot de passe tapé dans la page, l'empreinte elle-même n'ouvre rien."""
    from test_sceau_admin import Machine, connexion
    from ksocle.admin.acces import hacher
    contenu = hacher(MDP) if empreinte else MDP
    f = tmp_path / 'mdp'
    f.write_text(contenu + '\n')
    (tmp_path / 'm').mkdir()
    m = Machine(tmp_path / 'm', monkeypatch)
    c = m.demarrer(mdp_fichier=str(f))
    r = connexion(c, 'essai-admin', MDP)
    assert r.status_code == 200, r.text
    assert connexion(c, 'essai-admin', contenu if empreinte else MDP + 'x').status_code == 401
