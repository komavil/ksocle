#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""SBOM CycloneDX et audit des vulnérabilités (pip-audit) des dépendances Python d'une appliance Debian 13, quand
elles viennent des paquets Debian (python3-*) et non de PyPI.

Les versions sont celles que propose le dépôt Debian de la machine qui lance l'outil (apt-cache policy : même
distribution que l'appliance, Debian 13) ; la révision Debian (« -1 », « +dfsg ») est retirée pour obtenir la version
amont, interrogée ensuite dans la base de vulnérabilités PyPI par pip-audit. Limite : un correctif de sécurité
rétroporté par Debian sans changement de version amont est signalé comme vulnérable (faux positif à vérifier sur
security-tracker.debian.org).

Usage : qualite-debian.py SORTIE_DIR APPLI VERSION python3-paquet [python3-paquet …]
Produit SORTIE_DIR/<appli>-<version>-requirements.txt, -sbom.cdx.json, -pip-audit.txt ; code 1 si une vulnérabilité
est trouvée (le rapport est écrit dans tous les cas).
Outils : cyclonedx-py et pip-audit (venv ~/.local/qualite-venv par défaut, variable QUALITE_VENV).
"""
import os
import re
import subprocess
import sys

NOMS_PYPI = {'jwt': 'PyJWT', 'yaml': 'PyYAML', 'ldap3': 'ldap3', 'dateutil': 'python-dateutil', 'serial': 'pyserial',
             'multipart': 'python-multipart', 'pyvmomi': 'pyvmomi', 'zstandard': 'zstandard', 'nacl': 'PyNaCl',
             'openssl': 'pyOpenSSL', 'magic': 'python-magic', 'pam': 'python-pam', 'systemd': 'systemd-python'}


def version_debian(paquet: str) -> str:
    out = subprocess.run(['apt-cache', 'policy', paquet], capture_output=True, text=True, check=True).stdout
    m = re.search(r'Candidat\s*:\s*(\S+)|Candidate:\s*(\S+)', out)
    if not m or (m.group(1) or m.group(2)) == '(aucun)' or (m.group(1) or m.group(2)) == '(none)':
        raise SystemExit(f'{paquet} : absent du dépôt Debian de cette machine')
    v = m.group(1) or m.group(2)
    v = v.split(':', 1)[-1]                 # époque
    v = re.split(r'[-~+]', v, maxsplit=1)[0]  # révision Debian, dfsg
    return v


def main():
    sortie, appli, version, *paquets = sys.argv[1:]
    venv = os.environ.get('QUALITE_VENV', os.path.expanduser('~/.local/qualite-venv'))
    os.makedirs(sortie, exist_ok=True)
    base = os.path.join(sortie, f'{appli}-{version}')
    lignes = []
    for p in paquets:
        nom = p.removeprefix('python3-')
        lignes.append(f'{NOMS_PYPI.get(nom, nom)}=={version_debian(p)}')
    with open(base + '-requirements.txt', 'w') as f:
        f.write(f'# {appli} {version} : dépendances Python (paquets Debian 13, version amont)\n' + '\n'.join(lignes) + '\n')
    subprocess.run([os.path.join(venv, 'bin', 'cyclonedx-py'), 'requirements', base + '-requirements.txt',
                    '--output-reproducible', '-o', base + '-sbom.cdx.json'], check=True)
    r = subprocess.run([os.path.join(venv, 'bin', 'pip-audit'), '-r', base + '-requirements.txt', '--no-deps',
                        '--disable-pip', '--progress-spinner', 'off'], capture_output=True, text=True)
    with open(base + '-pip-audit.txt', 'w') as f:
        f.write(r.stdout + r.stderr)
    print('\n'.join(lignes))
    print((r.stdout + r.stderr).strip()[-2000:])
    sys.exit(0 if r.returncode == 0 else 1)


if __name__ == '__main__':
    main()
