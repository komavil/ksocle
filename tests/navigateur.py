# SPDX-License-Identifier: AGPL-3.0-or-later
"""Firefox du système piloté par son protocole Marionette (sans geckodriver) : juste ce qu'il faut pour ouvrir une page
file://, y exécuter du code et récupérer un fichier enregistré."""
import json
import re
import shutil
import socket
import subprocess
import time

BASE = {'app.update.enabled': False, 'browser.shell.checkDefaultBrowser': False, 'datareporting.policy.dataSubmissionEnabled': False,
        'browser.download.folderList': 2, 'browser.download.useDownloadDir': True, 'browser.download.always_ask_before_handling_new_types': False,
        'network.captive-portal-service.enabled': False, 'network.connectivity-service.enabled': False, 'marionette.port': 0}


class Firefox:
    def __init__(self, dossier, **prefs):
        self.d = dossier / 'recus'
        prof = dossier / 'profil'
        self.d.mkdir()
        prof.mkdir()
        p = {**BASE, 'browser.download.dir': str(self.d), **prefs}
        (prof / 'user.js').write_text(''.join(f'user_pref({json.dumps(k)}, {json.dumps(v)});\n' for k, v in p.items()))
        self.p = subprocess.Popen([shutil.which('firefox'), '--headless', '--marionette', '--no-remote', '--profile', str(prof)],
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        fin = time.time() + 60
        while True:                                          # port libre choisi par Firefox, écrit dans le profil
            m = re.search(r'marionette\.port", (\d+)', (prof / 'prefs.js').read_text()) if (prof / 'prefs.js').exists() else None
            if m and int(m[1]):
                break
            assert time.time() < fin and self.p.poll() is None, 'Firefox ne démarre pas'
            time.sleep(0.2)
        self.s = socket.create_connection(('127.0.0.1', int(m[1])), 30)
        self.s.settimeout(60)
        self.n = 0
        self._lire()
        self('WebDriver:NewSession', {'acceptInsecureCerts': False})

    def _lire(self):
        t = b''
        while not t.endswith(b':'):
            t += self.s.recv(1)
        reste, b = int(t[:-1]), b''
        while len(b) < reste:
            b += self.s.recv(reste - len(b))
        return json.loads(b)

    def __call__(self, cmd, params=None):
        self.n += 1
        b = json.dumps([0, self.n, cmd, params or {}]).encode()
        self.s.sendall(str(len(b)).encode() + b':' + b)
        _, _, err, res = self._lire()
        assert err is None, err
        return res

    def ouvrir(self, url):
        self('WebDriver:Navigate', {'url': url})

    def js(self, code):
        return self('WebDriver:ExecuteAsyncScript', {'script': f'const fin = arguments[arguments.length - 1]; (async () => {{ {code} }})().then(fin, (e) => fin("ERREUR " + e))',
                                                     'args': [], 'sandbox': None})['value']

    def recu(self, nom, delai=30):
        f, fin = self.d / nom, time.time() + delai
        while not f.exists() or not f.stat().st_size or list(self.d.glob('*.part')):
            assert time.time() < fin, f'{nom} non enregistré : {list(self.d.iterdir())}'
            time.sleep(0.1)
        return f.read_bytes()

    def fermer(self):
        self.s.close()
        self.p.terminate()
        self.p.wait(20)
