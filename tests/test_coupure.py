# SPDX-License-Identifier: AGPL-3.0-or-later
"""Coupure automatique de l'interface d'administration sur CVE des modules de connexion (ksocle.coupure et
ksocle.admin.coupure), sans réseau : base OSV simulée, serveur SMTP local jetable (127.0.0.1, port éphémère, aucun
envoi réel), nftables et systemctl simulés, console simulée (terminal de contrôle)."""
import asyncio
import json
import os
import socket
import socketserver
import threading
import time

import pytest

from ksocle import coupure as C
from ksocle import cve

H = {'X-Essai-Cle': 'cle-test', 'X-Requested-With': 'essai'}
VERSIONS = {'PyJWT': '2.8.0', 'httpx': '0.28.1', 'h11': '0.14.0', 'ldap3': '2.9.1', 'qrcode': '8.0'}


def fiche(id_='GHSA-aaaa-bbbb-cccc', nom='PyJWT', events=({'introduced': '0'}, {'fixed': '2.10.0'}), sev='HIGH',
          aliases=('CVE-2099-0001',), versions=None, **k):
    a = {'package': {'ecosystem': 'PyPI', 'name': nom},
         'ranges': [{'type': 'ECOSYSTEM', 'events': list(events)}] if events else []}
    if versions:
        a['versions'] = list(versions)
    f = {'id': id_, 'aliases': list(aliases), 'modified': '2099-01-01T00:00:00Z', 'summary': 'texte de la base',
         'affected': [a]}
    if sev:
        f['database_specific'] = {'severity': sev}
    f.update(k)
    return f


def paquet(nom='PyJWT', v=None):
    return cve.paquet('PyPI', nom, v or VERSIONS[nom])


class FauxOSV:
    """querybatch / vulns simulés : la base « répond » toute fiche du même nom de paquet (comme une base qui se
    tromperait de plage) ; la correspondance exacte est celle de ksocle."""

    def __init__(self, fiches=(), panne=None):
        self.fiches = {f['id']: f for f in fiches}
        self.envois, self.panne = [], panne

    def json(self, url, corps=None, maximum=0):
        if self.panne:
            raise cve.ErreurCve(self.panne, url='https://api.osv.dev', e='refus')
        if corps is not None:
            self.envois.append(json.loads(json.dumps(corps)))
            return {'results': [{'vulns': [{'id': f['id'], 'modified': f['modified']} for f in self.fiches.values()
                                           if f['affected'][0]['package']['name'] == q['package']['name']]}
                                for q in corps['queries']]}
        return self.fiches[url.rsplit('/', 1)[1]]


@pytest.fixture(autouse=True)
def _dns(monkeypatch):
    """Aucune résolution réelle : tout nom (sauf 127.0.0.1) se résout en une adresse de documentation (RFC 5737)."""
    vrai = socket.getaddrinfo

    def faux(h, p, *a, **k):
        if h in ('127.0.0.1', 'localhost'):
            return vrai(h, p, *a, **k)
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, '', ('192.0.2.10', p or 443))]
    monkeypatch.setattr(socket, 'getaddrinfo', faux)


# ============================================================================================== correspondance
def test_versions_embarquees_exactes_et_absents():
    p, absents = C.versions_embarquees(('PyJWT', 'ldap3', 'inexistant', 'bad name!'),
                                       lambda n: {'PyJWT': '2.8.0', 'ldap3': '2.9.1'}[n])
    assert [(x['nom'], x['version'], x['ecosysteme']) for x in p] == [('PyJWT', '2.8.0', 'PyPI'), ('ldap3', '2.9.1', 'PyPI')]
    assert absents == ['inexistant']


def test_modules_de_connexion_par_defaut():
    assert C.MODULES_CONNEXION == ('PyJWT', 'httpx', 'h11', 'ldap3', 'qrcode')


def test_declenche_si_la_plage_contient_la_version_exacte():
    d = C.declencheurs([(paquet(), fiche())])
    assert d == [{'id': 'CVE-2099-0001', 'alias': ['GHSA-aaaa-bbbb-cccc'], 'module': 'PyJWT', 'version': '2.8.0', 'severite': 'haute', 'score': None,
                  'corrigee': '2.10.0', 'lien': 'https://osv.dev/vulnerability/CVE-2099-0001'}]


@pytest.mark.parametrize('f', [
    fiche(events=({'introduced': '2.9.0'}, {'fixed': '2.10.0'})),        # plage d'après
    fiche(events=({'introduced': '0'}, {'fixed': '2.8.0'})),             # corrigée dans la version embarquée
    fiche(events=({'introduced': '0'}, {'last_affected': '2.7.9'})),
    fiche(events=None, versions=['2.7.0', '2.8.1']),                    # liste explicite sans notre version
    fiche(withdrawn='2099-02-01T00:00:00Z'),                            # fiche retirée
    fiche(aliases=()),                                                  # pas de CVE (GHSA seule)
    fiche(id_='MAL-2099-1', aliases=()),                                # paquet malveillant : jamais de coupure
    fiche(sev='MODERATE'),                                              # sous le seuil
    fiche(sev=None),                                                    # gravité inconnue
    fiche(nom='Autre'),                                                 # autre paquet sous le même id
])
def test_jamais_de_coupure_sur_une_fiche_douteuse(f):
    assert C.declencheurs([(paquet(), f)]) == []


def test_pep440_prereleases_et_last_affected():
    assert C.declencheurs([(paquet(v='2.10.0rc1'), fiche())])                      # 2.10.0rc1 < 2.10.0
    assert not C.declencheurs([(paquet(v='2.10.0.post1'), fiche())])
    assert C.declencheurs([(paquet(), fiche(events=({'introduced': '2.0'}, {'last_affected': '2.8.0'})))])
    # la seule liste `versions` (sans plage ECOSYSTEM) ne coupe pas (revue A4)
    assert not C.declencheurs([(paquet(), fiche(events=None, versions=['2.8.0']))])


def test_seuil_critique_et_cvss():
    haute = fiche(sev=None, severity=[{'type': 'CVSS_V3', 'score': 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N'}])
    assert C.declencheurs([(paquet(), haute)], 'haute')[0]['severite'] == 'haute'
    assert C.declencheurs([(paquet(), haute)], 'critique') == []
    assert C.declencheurs([(paquet(), fiche(sev='CRITICAL'))], 'critique')[0]['severite'] == 'critique'


def test_vex_non_concerne_et_acquittees():
    vex = [{'id': 'CVE-2099-0001', 'produits': [{'nom': 'pyjwt'}], 'etat': 'not_affected',
            'justification': 'vulnerable_code_not_in_execute_path', 'detail': ''}]
    vex = cve.lire_vex({"@context": "https://openvex.dev/ns/v0.2.0", "@id": "x", "author": "a",
                        "timestamp": "2026-12-28T00:00:00Z", "statements": [
                            {"vulnerability": {"name": "CVE-2099-0001"}, "products": [{"@id": "pkg:pypi/pyjwt"}],
                             "status": "not_affected", "justification": "vulnerable_code_not_in_execute_path"}]})
    assert C.declencheurs([(paquet(), fiche())], vex=vex) == []
    assert C.declencheurs([(paquet(), fiche())], acquittes=['CVE-2099-0001|PyJWT|2.8.0']) == []
    assert C.declencheurs([(paquet(v='2.9.0'), fiche())], acquittes=['CVE-2099-0001|PyJWT|2.8.0'])


def test_interroger_n_envoie_que_ecosysteme_nom_version():
    cl = FauxOSV([fiche()])
    t = C.interroger([paquet(), paquet('ldap3')], cl)
    assert len(t) == 1 and t[0][0]['nom'] == 'PyJWT'
    assert cl.envois == [{'queries': [{'package': {'ecosystem': 'PyPI', 'name': 'PyJWT'}, 'version': '2.8.0'},
                                      {'package': {'ecosystem': 'PyPI', 'name': 'ldap3'}, 'version': '2.9.1'}]}]


def test_interroger_hors_ligne_leve_jamais_vide():
    with pytest.raises(cve.ErreurCve):
        C.interroger([paquet()], FauxOSV([fiche()], panne='securite.injoignable'))
    with pytest.raises(cve.ErreurCve):
        C.interroger([paquet()], FauxOSV(), 'http://api.osv.dev')               # https seulement


def test_contexte_tls_verifie():
    import ssl
    ctx = cve.contexte_tls()
    assert ctx.verify_mode == ssl.CERT_REQUIRED and ctx.check_hostname and ctx.minimum_version >= ssl.TLSVersion.TLSv1_2


# ============================================================================================== état
DECL = C.declencheurs([(paquet(), fiche())])


def test_attente_puis_confirmation_30_min(tmp_path):
    m = C.Coupure(tmp_path / 'd')
    assert m.etat()['etat'] == 'en_service' and not m.coupee()
    m.noter_attente(DECL, 1000.0)
    assert m.etat()['etat'] == 'en_attente' and not m.coupee()
    assert m.confirmee(DECL, 1000.0 + C.CONFIRMATION - 1) == []
    assert m.confirmee(DECL, 1000.0 + C.CONFIRMATION) == DECL
    autre = C.declencheurs([(paquet('ldap3'), fiche('GHSA-x', 'ldap3', aliases=('CVE-2099-0002',)))])
    m.noter_attente(DECL + autre, 1000.0 + C.CONFIRMATION)
    assert m.confirmee(DECL + autre, 1000.0 + C.CONFIRMATION + 1) == DECL     # la nouvelle attend ses 30 min
    m.annuler_attente()
    assert m.etat()['etat'] == 'en_service'


def test_couper_fichier_0600_et_illisible_vaut_coupee(tmp_path):
    m = C.Coupure(tmp_path / 'd')
    m.couper(DECL, {'envoye': True})
    assert m.coupee() and oct(m.fichier.stat().st_mode & 0o777) == '0o600'
    m.fichier.write_text('{pas du json')
    m._cache = None
    assert m.etat()['etat'] == 'coupee' and m.coupee()
    m.fichier.unlink()
    os.symlink('/etc/hostname', m.fichier)
    assert m.etat()['etat'] == 'coupee'


def test_root_recoupe_si_l_appli_rouvre_sans_la_console(tmp_path):
    m = C.Coupure(tmp_path / 'd', tmp_path / 'root')
    m.couper(DECL)
    assert m.synchroniser()['coupee']
    m.fichier.unlink()                                        # service web compromis : efface l'état
    s = m.synchroniser()
    assert s['coupee'] and m.etat()['etat'] == 'coupee'
    m.fichier.write_text(json.dumps({'etat': 'en_service'}))
    assert m.synchroniser()['coupee'] and m.coupee()


def test_retablir_acquitte_et_nouvelle_cve_recoupe(tmp_path):
    m = C.Coupure(tmp_path / 'd', tmp_path / 'root')
    m.couper(DECL)
    r = m.retablir('console (admin)')
    assert r['retablie'] and r['par'] == 'console (admin)' and not m.coupee()
    assert 'CVE-2099-0001|PyJWT|2.8.0' in m.etat()['acquittes']
    assert not m.synchroniser()['coupee']
    assert C.declencheurs([(paquet(), fiche())], acquittes=m.etat()['acquittes']) == []
    m.couper(C.declencheurs([(paquet('ldap3'), fiche('GHSA-x', 'ldap3', aliases=('CVE-2099-0002',)))]))
    assert m.synchroniser()['coupee']


def test_restauration_kbak_ne_touche_pas_l_etat():
    from ksocle.admin.sauvegarde import _exclu
    assert _exclu('securite/coupure.json', ()) and _exclu('securite/coupure-console.json', ())


# ============================================================================================== réseau (root)
def test_nft_et_unites(tmp_path):
    lances = []
    m = C.Coupure(tmp_path / 'd', tmp_path / 'r', ports=(443, 8443, 'x', 70000), unites=('essai-admin.service', 'a;b'),
                  executer=lambda argv, e: lances.append((argv, e)) or (0, ''))
    assert m.ports == (443, 8443) and m.unites == ('essai-admin.service',)
    m.couper(DECL)
    assert m.appliquer()['coupee']
    argv, texte = lances[0]
    assert argv == ['nft', '-f', '-'] and 'delete table inet ksocle_coupure' in texte
    assert 'tcp dport { 443, 8443 } reject with tcp reset' in texte and 'hook input' in texte
    assert lances[1][0] == ['systemctl', 'stop', '--no-block', 'essai-admin.service']
    m.retablir('console (admin)')
    lances.clear()
    m.appliquer()
    assert 'reject' not in lances[0][1] and lances[1][0][1] == 'start'


def test_nft_en_echec_signale(tmp_path):
    m = C.Coupure(tmp_path / 'd', ports=(443,), executer=lambda a, e: (1, 'Error: syntax'))
    m.couper(DECL)
    with pytest.raises(C.ErreurCoupure):
        m.appliquer()


# ============================================================================================== ASGI
def _appeler(mw, chemin, type_='http', methode='GET'):
    envoye = []

    async def recevoir():
        return {'type': 'http.request'}

    async def envoyer(m):
        envoye.append(m)
    asyncio.run(mw({'type': type_, 'path': chemin, 'method': methode, 'headers': []}, recevoir, envoyer))
    return envoye


async def _app(scope, receive, send):
    await send({'type': 'http.response.start', 'status': 200, 'headers': []})
    await send({'type': 'http.response.body', 'body': b'ok'})


def test_middleware_coupe_tout_sauf_canaux_machine(tmp_path):
    m = C.Coupure(tmp_path / 'd')
    mw = C.MiddlewareCoupure(_app, m, garder=['/api/v1/ha/', '/sante'])
    assert _appeler(mw, '/api/v1/auth/login')[0]['status'] == 200
    m.couper(DECL)
    for chemin in ('/', '/api/v1/auth/login', '/auth/callback', '/api/v1/security/cutoff', '/api/v1/ha/../security',
                   '/api/v1/ha//x', '/api/v1/hax', '/sante/x', '/api/v1/ha/./x'):
        r = _appeler(mw, chemin)
        assert r[0]['status'] == 503, chemin
        corps = r[1]['body']
        assert b'CVE' not in corps and b'PyJWT' not in corps and b'2.8.0' not in corps
    assert _appeler(mw, '/api/v1/ha/etat')[0]['status'] == 200
    assert _appeler(mw, '/sante')[0]['status'] == 200
    assert _appeler(mw, '/ws', 'websocket') == [{'type': 'websocket.close', 'code': 1013}]
    h = dict(_appeler(mw, '/')[0]['headers'])
    assert h[b'cache-control'] == b'no-store' and b"default-src 'none'" in h[b'content-security-policy']


def test_page_neutre_sans_detail():
    p = C.page_coupure().decode()
    assert 'CVE-' not in p and 'console' in p.lower()


# ============================================================================================== e-mails
def test_email_coupure_contenu_et_rien_de_plus():
    sujet, texte = C.email_coupure(DECL, 'essai', 'appareil-01', (443,), True)
    assert '\n' not in sujet and 'CVE-2099-0001' in sujet
    for x in ('CVE-2099-0001', 'PyJWT 2.8.0', 'corrigée en 2.10.0', 'port 443', 'console', '(o/N)', '(y/N)',
              'canaux machine', 'appareil-01'):
        assert x in texte, x
    assert 'texte de la base' not in texte and '192.' not in texte and '/var/' not in texte


def test_email_coupure_texte_piege_neutralise():
    d = [dict(DECL[0], id='CVE-2099-0001\nBcc: x@y', module='PyJWT')]
    assert C.email_coupure(d, 'essai\nx', 'h\r\nBcc: a@b', ())[0].count('\n') == 0
    assert C._decl_propres(d) == []


def test_email_retablissement():
    s, t = C.email_retablissement(DECL, 'essai', 'appareil-01', 'console (admin)')
    assert 'console (admin)' in t and 'CVE-2099-0001' in t and 'remise en service' in s


# ============================================================================================== console
def test_console_locale():
    tty1, ttys0, pts = (4 << 8) | 1, (4 << 8) | 64, (136 << 8) | 0
    assert C.console_locale({}, tty1, False) and C.console_locale({}, ttys0, False)
    assert not C.console_locale({}, pts, False) and not C.console_locale({}, None, False)
    assert not C.console_locale({'SSH_CONNECTION': '1 2 3 4'}, tty1, True)
    assert C.console_locale({}, pts, True)                          # docker exec -it : l'hôte fait foi
    assert C.console_locale({}, (5 << 8) | 1, False)               # /dev/console


def test_cli_etat_retablir_question(tmp_path, monkeypatch, capsys):
    import io
    m = C.Coupure(tmp_path / 'd', tmp_path / 'r')
    m.couper(DECL)
    assert C.main(['etat'], coupure=m) == 0
    e = json.loads(capsys.readouterr().out)
    assert e['coupee'] and e['declencheurs'][0]['id'] == 'CVE-2099-0001'
    monkeypatch.setattr(C, 'console_locale', lambda *a, **k: False)
    assert C.main(['retablir', '--qui', 'x'], coupure=m) == 3 and m.coupee()
    monkeypatch.setattr(C, 'console_locale', lambda *a, **k: True)
    assert C.main(['question'], coupure=m, entree=io.StringIO('\n')) == 1 and m.coupee()
    vu = []
    assert C.main(['question', '--langue', 'en'], coupure=m, entree=io.StringIO('y\n'),
                  apres_retablissement=vu.append) == 0
    assert not m.coupee() and vu and 'back on' in capsys.readouterr().out


# ============================================================================================== admin (API)
class _SMTP(socketserver.StreamRequestHandler):
    def handle(self):
        self.wfile.write(b'220 essai\r\n')
        donnees = None
        while True:
            l = self.rfile.readline()
            if not l:
                return
            if donnees is not None:
                if l == b'.\r\n':
                    self.server.recus.append(b''.join(donnees).decode('utf-8', 'replace'))
                    donnees = None
                    self.wfile.write(b'250 ok\r\n')
                else:
                    donnees.append(l)
                continue
            c = l[:4].upper()
            if c in (b'EHLO', b'HELO'):
                self.wfile.write(b'250 essai\r\n')
            elif c == b'DATA':
                donnees = []
                self.wfile.write(b'354 go\r\n')
            elif c == b'QUIT':
                self.wfile.write(b'221 bye\r\n')
                return
            else:
                if c == b'RCPT':
                    self.server.rcpt.append(l.decode().strip())
                self.wfile.write(b'250 ok\r\n')


@pytest.fixture
def smtp():
    s = socketserver.ThreadingTCPServer(('127.0.0.1', 0), _SMTP)
    s.daemon_threads = True
    s.recus, s.rcpt = [], []
    threading.Thread(target=s.serve_forever, daemon=True).start()
    yield s
    s.shutdown()
    s.server_close()


@pytest.fixture
def appli(tmp_path, smtp):
    pytest.importorskip('fastapi')
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from ksocle.admin import Appli, Socle
    d = tmp_path / 'd'
    d.mkdir()
    socle = Socle(Appli(nom='essai', version='1.2.0', donnees=d, base=d / 'essai.sqlite', cle_passerelle='cle-test',
                        hote='appareil-01', coupure_garder=('/api/v1/ha/',), reauth_passerelle=True))
    socle.securite.dpkg = socle.securite.python = False
    socle.coupure.lire_version = lambda n: VERSIONS[n]
    socle.coupure.securite.client = FauxOSV([fiche()])
    socle.alertes.poser({'serveur': '127.0.0.1', 'port': smtp.server_address[1], 'securite': 'aucune',
                         'expediteur': 'essai@exemple.test'})
    app = FastAPI()
    socle.publiques.add('/api/v1/ha/etat')          # canal machine (authentifié par l'appli à sa façon)
    socle.installer(app)

    @app.get('/api/v1/ha/etat')
    async def ha():
        return {'ok': True}
    with TestClient(app) as c:
        yield c, socle, smtp
    socle.stock.fermer()


def test_desactivee_par_defaut_aucun_acces(appli):
    c, socle, _ = appli
    r = c.get('/api/v1/security/cutoff', headers=H).json()
    assert r['reglages']['actif'] is False and r['surveillance']['etat'] == 'inactive'
    assert r['modules_surveilles'] == list(C.MODULES_CONNEXION)
    socle.coupure.verifier()
    assert socle.coupure.securite.client.envois == []


@pytest.mark.parametrize('corps,cle', [
    ({'actif': True, 'emails': ['a@exemple.test']}, 'coupure.emails'),
    ({'actif': True, 'emails': ['a@exemple.test', 'A@exemple.test']}, 'coupure.emails'),
    ({'actif': True, 'emails': ['a@exemple.test', 'b@exemple.test', 'c@exemple.test']}, 'coupure.emails'),
    ({'emails': ['pas une adresse', 'b@exemple.test']}, 'champ.email'),
    ({'emails': ['a@exemple.test\r\nBcc: x@y.z', 'b@exemple.test']}, 'champ.email'),
    ({'seuil': 'moyenne'}, 'champ.choix'), ({'actif': 'oui'}, 'champ.booleen'),
])
def test_validation_des_reglages(appli, corps, cle):
    c, _, _ = appli
    r = c.put('/api/v1/security/cutoff', headers=H, json=corps)
    assert r.status_code == 422 and r.json()['key'] == cle


def test_activation_exige_un_serveur_d_envoi(appli):
    c, socle, _ = appli
    socle.stock.poser('alertes', {})
    r = c.put('/api/v1/security/cutoff', headers=H, json={'actif': True, 'emails': ['a@exemple.test', 'b@exemple.test']})
    assert r.status_code == 422 and r.json()['key'] == 'coupure.smtp'


def _activer(c, socle=None, client=None):
    if client is not None:
        socle.coupure.securite.client = client
    r = c.put('/api/v1/security/cutoff', headers=H,
              json={'actif': True, 'emails': ['admin1@exemple.test', 'admin2@exemple.test'], 'seuil': 'haute'})
    assert r.status_code == 200, r.text
    if socle is not None:
        for _ in range(200):                     # contrôle lancé en fond par l'activation
            if not socle.coupure.en_cours:
                break
            time.sleep(0.02)
    return r.json()


def test_detection_attente_confirmation_email_puis_coupure(appli, monkeypatch):
    c, socle, smtp = appli
    _activer(c, socle)
    cp = socle.coupure
    r = c.get('/api/v1/security/cutoff', headers=H).json()
    assert r['etat']['etat'] == 'en_attente' and r['confirmation_le'] and smtp.recus == []
    assert c.get('/api/v1/about').status_code == 200                       # pas encore coupée
    vrai = time.time
    monkeypatch.setattr(time, 'time', lambda: vrai() + C.CONFIRMATION + 10)
    cp.verifier()
    assert cp.moteur.coupee()
    assert sorted(x.lower() for x in smtp.rcpt) == ['rcpt to:<admin1@exemple.test>', 'rcpt to:<admin2@exemple.test>']
    m = smtp.recus[0]
    assert 'CVE-2099-0001' in m and 'PyJWT 2.8.0' in m and 'texte de la base' not in m
    # tout est coupé sauf le canal machine déclaré ; aucune route ne rétablit
    for meth, chemin in (('GET', '/'), ('GET', '/api/v1/about'), ('POST', '/api/v1/auth/login'),
                         ('PUT', '/api/v1/security/cutoff'), ('GET', '/api/v1/security/cutoff')):
        assert c.request(meth, chemin, headers=H, json={'actif': False}).status_code == 503, chemin
    assert c.get('/api/v1/ha/etat').status_code == 200
    lignes = [dict(x) for x in socle.stock.lire("SELECT action FROM socle_audit")]
    actions = [x['action'] for x in lignes]
    assert 'security.cutoff_enable' in actions and 'security.cutoff_pending' in actions and 'security.cutoff' in actions
    assert any(p['code'] == 'securite.coupure' for p in cp.problemes())


def test_fausse_alerte_disparue_annule_l_attente(appli):
    c, socle, smtp = appli
    _activer(c, socle)
    assert socle.coupure.moteur.etat()['etat'] == 'en_attente'
    socle.coupure.securite.client = FauxOSV([fiche(withdrawn='2099-01-02T00:00:00Z')])
    socle.coupure.verifier()
    assert socle.coupure.moteur.etat()['etat'] == 'en_attente'          # une seule réponse vide ne suffit pas
    socle.coupure.verifier()
    assert socle.coupure.moteur.etat()['etat'] == 'en_service' and smtp.recus == []


def test_base_menteuse_hors_plage_ne_coupe_pas(appli, monkeypatch):
    c, socle, smtp = appli
    _activer(c, socle, FauxOSV([fiche(events=({'introduced': '3.0.0'},))]))
    vrai = time.time
    monkeypatch.setattr(time, 'time', lambda: vrai() + 2 * C.CONFIRMATION)
    socle.coupure.verifier()
    assert socle.coupure.moteur.etat()['etat'] == 'en_service' and smtp.recus == []


def test_hors_ligne_affiche_et_alerte(appli, monkeypatch):
    c, socle, _ = appli
    _activer(c, socle, FauxOSV(panne='securite.injoignable'))
    r = c.get('/api/v1/security/cutoff', headers=H).json()
    assert r['surveillance']['etat'] == 'hors_ligne' and r['surveillance']['erreur']['cle'] == 'securite.injoignable'
    assert r['etat']['etat'] == 'en_service'
    vrai = time.time
    monkeypatch.setattr(time, 'time', lambda: vrai() + C.HORS_LIGNE + 10)
    assert any(p['code'] == 'securite.coupure_hors_ligne' for p in socle.coupure.problemes())


def test_email_coupure_rate_coupe_quand_meme(appli, monkeypatch):
    c, socle, _ = appli
    _activer(c, socle, FauxOSV())
    socle.alertes.poser({'port': 1})
    socle.coupure.couper(C.declencheurs([(paquet(), fiche())]))
    e = socle.coupure.moteur.etat()
    assert e['etat'] == 'coupee' and e['email']['envoye'] is False


def test_email_d_essai_aux_deux_adresses(appli):
    c, _, smtp = appli
    _activer(c)
    r = c.post('/api/v1/security/cutoff/test-email', headers=H, json={})
    assert r.status_code == 200 and len(smtp.rcpt) == 2


def test_verifier_maintenant_borne(appli):
    c, socle, _ = appli
    _activer(c, socle)
    assert c.post('/api/v1/security/cutoff/check', headers=H, json={}).status_code == 200
    time.sleep(0.2)
    assert c.post('/api/v1/security/cutoff/check', headers=H, json={}).status_code == 429


def test_ctl_retablit_audit_et_email(appli, monkeypatch, capsys):
    c, socle, smtp = appli
    _activer(c, socle, FauxOSV())
    socle.coupure.couper(C.declencheurs([(paquet(), fiche())]))
    smtp.recus.clear()
    from ksocle.admin import ctl
    monkeypatch.setattr(C, 'console_locale', lambda *a, **k: True)
    assert ctl.main(socle.appli, ['coupure', 'retablir', '--qui', 'console (admin)']) == 0
    assert not socle.coupure.moteur.coupee()
    assert 'remise en service' in smtp.recus[0] and 'console (admin)' in smtp.recus[0]
    actions = [dict(x)['action'] for x in socle.stock.lire("SELECT action FROM socle_audit")]
    assert 'security.cutoff_restored' in actions
    assert c.get('/api/v1/about').status_code == 200


def test_unites_systemd():
    u = C.unites_systemd('essai', '/usr/sbin/essai-ctl', '/var/lib/essai/data/securite/coupure.json',
                         '/var/lib/essai/coupure')
    assert sorted(u) == ['essai-coupure-maj.service', 'essai-coupure.path', 'essai-coupure.service',
                         'essai-coupure.timer']
    s = u['essai-coupure.service']
    assert 'PartOf=nftables.service' in s and 'ReloadPropagatedFrom=nftables.service' in s
    assert 'Before=essai.service' in s and 'EnvironmentFile=/etc/essai/coupure.env' in s
    assert 'RequiresMountsFor=/var/lib/essai/data /var/lib/essai/coupure' in s
    assert 'EnvironmentFile=/etc/essai/coupure.env' in u['essai-coupure-maj.service']
    assert 'ExecStart=/usr/sbin/essai-ctl coupure appliquer' in u['essai-coupure-maj.service']
    assert 'PathChanged=/var/lib/essai/data/securite/coupure.json' in u['essai-coupure.path']
    assert not any('@' in t.replace('@APPLI@', '') and '@CTL@' in t for t in u.values())
    with pytest.raises(C.ErreurCoupure):
        C.unites_systemd('essai', 'essai-ctl; rm -rf /', '/x', '/y')
    with pytest.raises(C.ErreurCoupure):
        C.unites_systemd('essai', '/usr/sbin/essai-ctl', '/x', '/y/../z')


# ============================================================================================== revue de sécurité
# Non-régression des constats de la revue (docs/securite/coupure-cve-0.5.0.md) : A = application / API,
# S = système, X = attaquant.
def test_revue_a1_base_toujours_osv_publique(appli, monkeypatch):
    c, socle, _ = appli
    socle.securite.poser({'osv_url': 'https://miroir.exemple.test'}) if hasattr(socle.securite, 'poser') else None
    vus = []
    vrai = C.interroger
    monkeypatch.setattr(C, 'interroger', lambda p, cl, url=cve.OSV_URL: vus.append(url) or vrai(p, cl, url))
    _activer(c, socle)
    socle.coupure.verifier()
    assert vus and set(vus) == {cve.OSV_URL}


def test_revue_a1_une_reponse_vide_ne_leve_pas_l_attente(tmp_path):
    m = C.Coupure(tmp_path / 'd')
    m.noter_attente(DECL)
    assert not m.negatif() and m.etat()['etat'] == 'en_attente'
    m.noter_attente(DECL)                                     # revue entre-temps : compteur remis à zéro
    assert not m.negatif() and m.negatif() and m.etat()['etat'] == 'en_service'


def test_revue_a2_x6_aucun_texte_libre_de_la_base():
    piege = fiche(events=({'introduced': '0'}, {'fixed': '2.11.0 voir https://piege.exemple.test'}))
    assert C.declencheurs([(paquet(), piege)]) == []          # plage au texte invalide : écartée en entier
    d = [dict(DECL[0], corrigee='99.0 \x9b2J rappeler')]
    assert C._decl_propres(d)[0]['corrigee'] == ''
    assert C.resume_console({'declencheurs': d})['declencheurs'][0]['corrigee'] == ''
    for car in ('\x9b', '\u202e', '\u2066', '\u200b', '\ufeff', '\x85'):
        assert car not in cve.sans_controle(f'a{car}b')
    assert C.version_pep440('2.10.0') and C.version_pep440('1.0rc1') and not C.version_pep440('1.0 x')


def test_revue_a3_reglages_figes_pendant_l_attente(appli):
    c, socle, _ = appli
    _activer(c, socle)
    assert socle.coupure.moteur.etat()['etat'] == 'en_attente'
    for corps in ({'actif': False}, {'seuil': 'critique'}, {'emails': ['x@exemple.test', 'y@exemple.test']}):
        r = c.put('/api/v1/security/cutoff', headers=H, json=corps)
        assert r.status_code == 409 and r.json()['key'] == 'coupure.verrou', corps
    assert socle.coupure.cfg()['actif'] is True


def test_revue_a3_a9_desactiver_previent_les_anciennes_adresses(appli):
    c, socle, smtp = appli
    _activer(c, socle, FauxOSV([]))
    assert socle.coupure.moteur.etat()['etat'] == 'en_service'
    r = c.put('/api/v1/security/cutoff', headers=H, json={'emails': ['admin1@exemple.test', 'autre@exemple.test']})
    assert r.status_code == 200
    assert any('remplac' in m for m in smtp.recus)
    assert 'rcpt to:<admin2@exemple.test>' in [x.lower() for x in smtp.rcpt]
    r = c.put('/api/v1/security/cutoff', headers=H, json={'actif': False})
    assert r.status_code == 200 and any('DÉSACTIVÉE' in m or 'DISABLED' in m for m in smtp.recus)
    lignes = [dict(x) for x in socle.stock.lire("SELECT action, detail FROM socle_audit")]
    reg = [x for x in lignes if x['action'] == 'security.cutoff_settings']
    assert reg and 'a***@exemple.test' in str(reg[-1]['detail']) and 'admin2@' not in str(reg[-1]['detail'])
    assert sum(x['action'] == 'security.cutoff_notice' for x in lignes) == 2


def test_revue_a4_x7_gravite_du_paquet_vise_et_plages_strictes():
    f = fiche(sev=None)
    f['severity'] = [{'type': 'CVSS_V3', 'score': 'CVSS:3.1/AV:N/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:L'}]
    f['affected'].append({'package': {'ecosystem': 'PyPI', 'name': 'autre'},
                          'ecosystem_specific': {'severity': 'CRITICAL'}})
    assert C.declencheurs([(paquet(), f)], 'haute') == []      # score bas du paquet visé, pas le libellé d'un autre
    assert C.declencheurs([(paquet(), fiche(events=({'introduced': 'v1-x'}, {'fixed': '9.0'})))]) == []
    f1 = fiche('GHSA-aaaa-bbbb-cccc', aliases=('CVE-2099-0001',))
    f2 = fiche('PYSEC-2099-1', aliases=('CVE-2099-0001',))
    vex = [{'id': 'GHSA-aaaa-bbbb-cccc', 'etat': 'not_affected', 'justification': 'code_not_reachable',
            'detail': '', 'produits': [{'ecosysteme': 'PyPI', 'nom': 'PyJWT', 'version': ''}]}]
    assert len(C.declencheurs([(paquet(), f1), (paquet(), f2)])) == 1
    # la même CVE publiée par une 2e fiche (PYSEC) ne coupe pas si la 1re est déclarée « non concerné »
    assert C.declencheurs([(paquet(), f1), (paquet(), f2)], vex=vex) == []


def test_revue_a5_acquittement_de_tous_les_identifiants(tmp_path):
    m = C.Coupure(tmp_path / 'd', tmp_path / 'r')
    f = fiche(aliases=('CVE-2099-0001', 'CVE-2099-0009', 'PYSEC-2099-7'))
    m.couper(C.declencheurs([(paquet(), f)]))
    m.retablir('console (admin)')
    acq = m.etat()['acquittes']
    for g in (fiche(aliases=('CVE-2099-0009', 'CVE-2099-0001')), fiche('PYSEC-2099-7', aliases=('CVE-2099-0009',)),
              fiche(aliases=('CVE-2099-0009',))):
        assert C.declencheurs([(paquet(), g)], acquittes=acq) == [], g['aliases']
    assert C._id_cve(fiche(aliases=('CVE-2099-0009', 'CVE-2099-0001'))) == 'CVE-2099-0001'


def test_revue_a6_activer_repart_de_zero(appli):
    c, socle, _ = appli
    m = socle.coupure.moteur
    m.noter_attente(DECL, time.time() - 10 * C.CONFIRMATION)  # vieille attente laissée par une désactivation
    socle.coupure.stock.poser('coupure', dict(socle.coupure.cfg(), actif=False))
    m.annuler_attente()
    socle.coupure.poser({'actif': True, 'emails': ['a@exemple.test', 'b@exemple.test']})
    assert m.etat()['etat'] == 'en_service' and 'vus' not in m.etat()


@pytest.mark.parametrize('g', ['/', '/api/', '/api/v1/', '/auth/', '/api/v1/auth/', '/api/v1/security/',
                               '/api/v1/a', '/api/v1/ac', '/api/v1/ha/../auth/', '/api//ha/', 'api/v1/ha/', '/api/v1'])
def test_revue_a7_prefixes_gardes_refuses(g):
    assert not C.garder_valide(g)
    with pytest.raises(C.ErreurCoupure):
        C.valider_garder([g])


def test_revue_a7_prefixe_garde_valide_et_socle_refuse(tmp_path):
    assert C.garder_valide('/api/v1/ha/') and C.garder_valide('/sante')
    from ksocle.admin import Appli, Socle
    with pytest.raises(C.ErreurCoupure):
        Socle(Appli(nom='essai', version='1.0.0', donnees=tmp_path, base=tmp_path / 'b.sqlite', coupure_garder=('/',)))


def test_revue_a8_operateur_ne_voit_que_l_etat(appli):
    c, socle, _ = appli
    _activer(c, socle)
    r = socle.coupure.publique(admin=False)
    assert r['reglages']['emails'] == ['a***@exemple.test', 'a***@exemple.test'] and r['reglages']['active_par'] is None
    assert set(r['etat']) <= {'etat', 'coupee_le'} and 'modules' not in r['surveillance']
    assert C.__name__ and socle.coupure.publique()['etat']['declencheurs']


def test_revue_a10_x4_coupure_devant_un_middleware_ajoute_apres(tmp_path):
    pytest.importorskip('fastapi')
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from ksocle.admin import Appli, Socle
    socle = Socle(Appli(nom='essai', version='1.0.0', donnees=tmp_path, base=tmp_path / 'b.sqlite'))
    app = FastAPI()
    socle.installer(app)
    vus = []

    @app.middleware('http')
    async def mw_appli(request, suite):
        vus.append(request.headers.get('authorization'))
        return await suite(request)
    socle.coupure.moteur.couper(DECL)
    with TestClient(app) as c:
        assert c.get('/api/v1/about', headers={'Authorization': 'Bearer x'}).status_code == 503
    assert vus == []
    socle.stock.fermer()


def test_revue_a12_email_d_essai_borne(appli):
    c, socle, _ = appli
    _activer(c, socle, FauxOSV([]))
    assert c.post('/api/v1/security/cutoff/test-email', headers=H, json={}).status_code == 200
    r = c.post('/api/v1/security/cutoff/test-email', headers=H, json={})
    assert r.status_code == 429


def test_revue_s1_s8_regle_avant_redirection_boucle_et_adresses(tmp_path):
    lances = []
    m = C.Coupure(tmp_path / 'd', tmp_path / 'r', ports=(8443,), adresses=('192.0.2.10', '2001:db8::1', 'x'),
                  executer=lambda a, e: lances.append(e) or (0, ''))
    assert len(m.adresses) == 2
    t = m.regles_nft()
    assert 'iif "lo" accept' in t
    assert 'ip daddr { 192.0.2.10 } tcp dport { 8443 } reject' in t
    assert 'ip daddr { 192.0.2.10 } meta l4proto tcp ct original proto-dst { 8443 } reject' in t
    assert 'ip6 daddr { 2001:db8::1 } tcp dport { 8443 } reject' in t
    sans = C.Coupure(tmp_path / 'd', ports=(443,)).regles_nft()
    assert 'meta l4proto tcp ct original proto-dst { 443 } reject with tcp reset' in sans and 'daddr' not in sans


def test_revue_s3_racine_root_exigee(tmp_path):
    d = tmp_path / 'd'
    with pytest.raises(C.ErreurCoupure) as e:
        C.verifier_racine(d / 'securite', d)
    assert e.value.params['motif'] == 'dans_les_donnees'
    with pytest.raises(C.ErreurCoupure) as e:
        C.verifier_racine(tmp_path / 'r', d)                 # le dossier appartient à l'utilisateur des tests
    assert e.value.params['motif'] == 'droits'
    m = C.Coupure(d, root=True)                               # root sans racine déclarée : refus, jamais de rétablissement
    m.couper(DECL)
    with pytest.raises(C.ErreurCoupure):
        m.retablir('console (admin)')
    assert m.coupee()


def test_revue_s5_unites_arretees_meme_si_nft_echoue(tmp_path):
    lances = []
    m = C.Coupure(tmp_path / 'd', tmp_path / 'r', ports=(443,), unites=('essai-admin.service',),
                  executer=lambda a, e: lances.append(a) or ((1, 'Error') if a[0] == 'nft' else (0, '')))
    m.couper(DECL)
    with pytest.raises(C.ErreurCoupure):
        m.appliquer()
    assert ['systemctl', 'stop', '--no-block', 'essai-admin.service'] in lances


def test_revue_s6_email_exact_sans_regle_reseau():
    _, t = C.email_coupure(DECL, 'essai', 'appareil-01', (), False)
    assert 'pas de règle de pare-feu' in t and 'port 443' not in t
    _, t = C.email_coupure(DECL, 'essai', 'appareil-01', (8443,), False, reseau=False)
    assert 'pas de règle de pare-feu' in t
    _, t = C.email_coupure(DECL, 'essai', 'appareil-01', (8443,), False, reseau=True)
    assert 'port 8443, refusé par le pare-feu' in t


def test_revue_s12_syslog_sans_cve(appli, monkeypatch):
    c, socle, _ = appli
    vus = []
    monkeypatch.setattr(socle.securite, '_syslog', lambda n, t: vus.append(t))
    socle.coupure.couper(DECL)
    assert vus and 'CVE' not in vus[0]


def test_revue_s14_x3_fichier_illisible_apres_un_retablissement(tmp_path):
    m = C.Coupure(tmp_path / 'd', tmp_path / 'r')
    m.fichier.parent.mkdir(parents=True)
    m.fichier.write_text('{abîmé')
    assert m.synchroniser()['coupee']
    m.retablir('console (admin)')
    assert not m.synchroniser()['coupee']
    time.sleep(0.01)
    m.fichier.write_text('{abîmé de nouveau, autre occurrence')
    assert m.synchroniser()['coupee']                         # nouvelle occurrence enregistrée par root
    m.fichier.unlink()
    assert m.synchroniser()['coupee'] and m.etat()['etat'] == 'coupee'


def test_revue_x2_effacer_l_etat_ne_rouvre_pas_le_middleware(tmp_path):
    m = C.Coupure(tmp_path / 'd', tmp_path / 'r')
    m.couper(DECL)
    assert m.coupee() and m.synchroniser()['coupee']          # vue par root (unité .path, quelques secondes)
    m.fichier.unlink()
    m._cache = None
    assert m.coupee()                                         # vue coupée : reste coupée
    m.fichier.write_text(json.dumps({'etat': 'en_service'}))
    m._cache = None
    assert m.coupee()
    m.retablir('console (admin)')
    m._cache = None
    assert not m.coupee()                                     # seule la console (champ « retablie ») rouvre


def test_revue_s15_x9_conteneur_jamais_par_l_environnement(monkeypatch):
    monkeypatch.setenv('container', '1')
    monkeypatch.setattr(C.os.path, 'exists', lambda p: False)
    monkeypatch.setattr(C.Path, 'read_text', lambda self, *a, **k: '0::/user.slice')
    assert C._en_conteneur() is False
    assert not C.console_locale({'container': '1'}, (136 << 8) | 0)


def test_revue_s10_x8_pas_d_ecriture_a_travers_un_lien(tmp_path):
    cible = tmp_path / 'ailleurs'
    cible.mkdir()
    d = tmp_path / 'd'
    d.mkdir()
    os.symlink(cible, d / 'securite')
    m = C.Coupure(d, tmp_path / 'r')
    with pytest.raises(C.ErreurCoupure):
        m.couper(DECL)
    assert os.listdir(cible) == []


def test_revue_s11_autorites_du_systeme_pas_de_l_environnement(monkeypatch, tmp_path):
    import ssl
    faux = tmp_path / 'ca.pem'
    faux.write_text('')
    monkeypatch.setenv('SSL_CERT_FILE', str(faux))
    vus = {}
    vrai = ssl.create_default_context
    monkeypatch.setattr(ssl, 'create_default_context', lambda *a, **k: vus.update(k) or vrai(*a, **k))
    ctx = cve.contexte_tls()
    assert ctx.verify_mode == ssl.CERT_REQUIRED and ctx.check_hostname
    assert str(faux) not in (vus.get('cafile') or '') and (vus.get('cafile') or vus.get('capath'))
