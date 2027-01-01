# SPDX-License-Identifier: AGPL-3.0-or-later
"""Écrans de mise en service d'une mise à jour (web/socle/voies.js) : textes FR / EN de chaque voie, étape et résultat du
socle ; au navigateur (web/charte/voies-exemple.html, API simulée, sans réseau) : choix, attente, progression à travers la
coupure, première relance directe du noyau, redémarrage complet, textes du moteur jamais lus comme du HTML."""
import functools
import http.server
import json
import re
import shutil
import subprocess
import threading
from pathlib import Path

import pytest

import ksocle
from ksocle.admin import voies

WEB = Path(ksocle.chemin_web())
SOCLE = WEB / 'socle'
JS = (SOCLE / 'voies.js').read_text(encoding='utf-8')
NODE = shutil.which('node')


@pytest.mark.skipif(not NODE, reason='node absent')
def test_textes_fr_en():
    js = ("global.document = { documentElement: { dataset: {} } }; global.I18N = { fr: {}, en: {} };"
          f"eval(require('fs').readFileSync({json.dumps(str(SOCLE / 'i18n.js'))}, 'utf8')); console.log(JSON.stringify(I18N));")
    i = json.loads(subprocess.run([NODE, '-e', js], capture_output=True, text=True, timeout=30, check=True).stdout)
    fr, en = ({k for k in i[x] if k.startswith('mv.')} for x in ('fr', 'en'))
    assert fr == en and len(fr) > 90
    composees = {f'mv.{p}_{v.replace("-", "_")}' for p in 'vdnp' for v in voies.VOIES if (p, v) != ('p', '')}
    composees |= {f'mv.{p}_{r}' for p in 'rt' for r in ('reussie', 'repli', 'retour', 'annulee')}
    composees |= {f'mv.e_{x}' for x in re.findall(r": '(\w+)'", JS[JS.index('const MV_ETAPES'):JS.index('const MV_RESULTATS')])}
    ecrites = {k for k in re.findall(r"'(mv\.[a-z_]+)'", JS)} | {f'mv.{k}' for k in ('h_date', 'h_image', 'h_voie', 'h_resultat', 'h_coupure')}
    assert composees | ecrites <= fr, sorted((composees | ecrites) - fr)
    assert not fr - composees - ecrites, 'textes jamais affichés'


def test_memes_chemins_et_voies_que_le_serveur():
    bloc = JS[JS.index('const MV_CHEMINS'):JS.index('/* étapes')]
    assert dict(re.findall(r"(\w+): '(/api[^']+)'", bloc)) == voies.CHEMINS
    assert tuple(re.findall(r"'([a-z-]+)'", JS[JS.index('const MV_VOIES'):JS.index('const MV_CHEMINS')])) == voies.VOIES


@pytest.fixture(scope='module')
def nav():
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        pytest.skip('playwright absent')

    class Muet(http.server.SimpleHTTPRequestHandler):
        def log_message(self, *a):
            pass

    srv = http.server.ThreadingHTTPServer(('127.0.0.1', 0), functools.partial(Muet, directory=str(WEB)))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    with sync_playwright() as p:
        try:
            b = p.chromium.launch()
        except Exception as e:                              # Chromium non installé
            srv.shutdown()
            pytest.skip(f'chromium absent : {e}')
        yield b, f'http://127.0.0.1:{srv.server_port}/charte/voies-exemple.html'
        b.close()
    srv.shutdown()


@pytest.fixture
def ouvrir(nav):
    b, base = nav
    ctx, erreurs = [], []

    def f(cas, plus=''):
        c = b.new_context(locale='fr')
        ctx.append(c)
        pg = c.new_page()
        pg.on('pageerror', lambda e: erreurs.append(str(e)))
        pg.goto(f'{base}?lang=fr&cas={cas}{plus}#/immuable')
        pg.wait_for_selector('[data-mv="redem"]')
        return pg
    yield f
    for c in ctx:
        c.close()
    assert not erreurs


def preuve(pg, machine='exemple-01', secret='exemple'):
    pg.fill('#mv-m', machine)
    pg.fill('#mv-s', secret)
    pg.click('.dlg button[type="submit"]')


def test_mise_en_service_a_travers_la_coupure(ouvrir):
    pg = ouvrir('attente', '&pas=1100')
    pg.click('[data-mv="voir"]')
    pg.wait_for_selector('#mv-m')
    assert 'la machine ne redémarre pas' in pg.inner_text('.dlg .mv-choix b')
    preuve(pg, secret='faux')
    pg.wait_for_selector('.dlg .mv-err .resultat.ko')
    assert pg.input_value('#mv-s') == '' and pg.evaluate('document.activeElement.id') == 'mv-s'
    preuve(pg)
    pg.wait_for_selector('.dlg', state='detached')
    pg.wait_for_selector('.mv-vif .resultat.attente')
    assert pg.evaluate('VOIES.enCours()') and pg.locator('[data-mv="voir"]').count() == 0
    pg.wait_for_function("(document.querySelector('.mv-temps') || {}).textContent", timeout=20000)
    assert 'Interruption en cours' in pg.inner_text('.mv-vif') and pg.get_attribute('.mv-vif', 'aria-live') == 'polite'
    pg.wait_for_selector('.mv-vif .resultat.ok', timeout=20000)
    assert 'Coupure mesurée : 12 s' in pg.inner_text('.mv-vif') and not pg.evaluate('VOIES.enCours()')


def test_travail_en_cours_pas_de_bouton(ouvrir):
    pg = ouvrir('occupe')
    pg.click('[data-mv="voir"]')
    pg.wait_for_selector('[data-r="encore"]')
    assert pg.locator('.dlg button[type="submit"]').count() == 0 and pg.locator('#mv-m').count() == 0
    assert 'collecte en cours' in pg.inner_text('.dlg')


def test_premiere_relance_directe_sur_demande_et_case_cochee(ouvrir):
    pg = ouvrir('premiere')
    pg.click('[data-mv="voir"]')
    pg.wait_for_selector('#mv-m')
    assert 'redémarre complètement' in pg.inner_text('.mv-choix') and pg.locator('#mv-neuf').count() == 0
    pg.click('.dlg details:has(#mv-v) summary')
    assert pg.eval_on_selector_all('#mv-v option', 'l => l.map(o => o.value)') == ['', 'kexec']
    pg.select_option('#mv-v', 'kexec')
    pg.click('[data-r="autre"]')
    pg.wait_for_selector('#mv-neuf')
    pg.evaluate("window.envois = []; const a = api; window.api = (c, o) => { if (o && o.body && c.endsWith('/activer')) envois.push(o.body); return a(c, o); }; 0")
    preuve(pg)
    assert 'console' in pg.inner_text('.dlg .mv-err') and pg.evaluate('envois.length') == 0
    pg.check('#mv-neuf')
    pg.click('.dlg button[type="submit"]')
    pg.wait_for_selector('.dlg', state='detached')
    assert pg.evaluate('envois') == [{'voie': 'kexec', 'premiere': True, 'machine': 'exemple-01', 'secret': 'exemple'}]


def test_voie_demandee_refusee(ouvrir):
    pg = ouvrir('complet')
    pg.click('[data-mv="voir"]')
    pg.wait_for_selector('#mv-v', state='attached')
    pg.click('.dlg details:has(#mv-v) summary')
    pg.select_option('#mv-v', 'kexec')
    pg.click('[data-r="autre"]')
    pg.wait_for_selector('[data-r="encore"]')
    assert 'pas possible' in pg.inner_text('.dlg') and 'verrouillé' in pg.inner_text('.dlg') and pg.locator('#mv-m').count() == 0


def test_redemarrage_complet_interrompt_seulement_si_coche(ouvrir):
    pg = ouvrir('occupe', '&pas=700')
    pg.click('[data-mv="redem"]')
    pg.wait_for_selector('#mv-f')
    preuve(pg)
    assert 'Cocher' in pg.inner_text('.dlg .mv-err') and pg.locator('.dlg').count() == 1
    pg.check('#mv-f')
    pg.click('.dlg button[type="submit"]')
    pg.wait_for_selector('.dlg', state='detached')
    assert pg.evaluate('VOIES.enCours()')
    pg.wait_for_function('!VOIES.enCours()', timeout=20000)


def test_restauration_en_cours_aucun_redemarrage_propose(ouvrir):
    pg = ouvrir('intouchable')
    pg.click('[data-mv="redem"]')
    pg.wait_for_selector('.mv-forcer .note')
    assert 'restauration en cours : attendre la fin' in pg.inner_text('.mv-forcer')
    assert pg.locator('#mv-f').count() == 0 and pg.is_disabled('.dlg button[type="submit"]')


def test_restauration_commencee_entre_temps(ouvrir):
    pg = ouvrir('occupe')
    pg.click('[data-mv="redem"]')
    pg.wait_for_selector('#mv-f')
    pg.check('#mv-f')
    pg.evaluate("const a = api; window.api = async (c, o) => { if (c.endsWith('/redemarrage')) throw Object.assign(new Error('restauration en cours : attendre la fin'), { status: 409 }); "
                "const r = await a(c, o); if (c.endsWith('/voie')) r.intouchables = ['restauration en cours']; return r; }; 0")
    preuve(pg)
    pg.wait_for_selector('#mv-f', state='detached')
    assert pg.is_disabled('.dlg button[type="submit"]') and 'restauration en cours' in pg.inner_text('.mv-forcer')


def test_travail_commence_entre_temps(ouvrir):
    pg = ouvrir('attente')
    pg.click('[data-mv="redem"]')
    pg.wait_for_selector('#mv-m')
    assert pg.locator('#mv-f').count() == 0
    pg.evaluate("const a = api; window.api = async (c, o) => { const r = c.endsWith('/redemarrage') && !o.body.forcer ? null : await a(c, o); "
                "if (!r) throw Object.assign(new Error('collecte en cours : à confirmer'), { status: 409 }); if (c.endsWith('/voie')) r.occupe = ['collecte en cours']; return r; }; 0")
    preuve(pg)
    pg.wait_for_selector('#mv-f')
    assert not pg.is_checked('#mv-f') and 'collecte en cours' in pg.inner_text('.mv-forcer')


def test_reglages_et_alerte(ouvrir):
    pg = ouvrir('bloque')
    assert 'Mise à jour retenue' in pg.inner_text('.mv-corps') and 'sans doute bloqué' in pg.inner_text('.mv-corps')
    pg.click('details[data-id="reglages"] summary')
    pg.uncheck('[data-voie="kexec"]')
    pg.click('details[data-id="reglages"] button')
    pg.wait_for_selector('#mv-m')
    preuve(pg)
    pg.wait_for_selector('.dlg', state='detached')
    pg.wait_for_function("!document.querySelector('[data-voie=\"kexec\"]').checked")
    assert pg.is_checked('[data-voie="services"]') and pg.get_attribute('details[data-id="reglages"]', 'open') is not None


def test_un_releve_ne_deplace_pas_le_clavier(ouvrir):
    pg = ouvrir('attente')
    pg.focus('[data-mv="voir"]')
    pg.evaluate('VOIES.relever()')
    assert pg.evaluate("document.activeElement.dataset.mv") == 'voir'


PONT = "const a0 = window.a0 = api; window.api = async (c, o = {}) => { const r = await pont(c, o); return r === undefined ? a0(c, o) : r; }; 0"


def test_fermer_la_fenetre_n_annule_pas_et_le_refus_se_dit(ouvrir):
    pg = ouvrir('attente')
    pg.click('[data-mv="voir"]')
    pg.wait_for_selector('#mv-m')
    pg.evaluate("window.pont = async c => { if (c.endsWith('/activer')) { await new Promise(r => { window.finir = r; }); throw Object.assign(new Error('collecte en cours'), { status: 409 }); } }; " + PONT)
    preuve(pg)
    pg.wait_for_function("document.querySelector('.dlg [data-r=\"non\"]').textContent.includes('la demande continue')")
    pg.click('.dlg [data-r="non"]')
    assert 'Demande envoyée' in pg.inner_text('.mv-vif') and pg.evaluate('VOIES.enCours()')
    pg.evaluate('VOIES.relever()')                      # relevé pendant la relecture : toujours en cours
    assert pg.evaluate('VOIES.enCours()')
    pg.evaluate('finir()')
    pg.wait_for_function('!VOIES.enCours()')
    assert 'Collecte en cours' in pg.inner_text('body') and pg.locator('[data-mv="voir"]').count() == 1


def test_autre_voie_choisie_rien_a_envoyer_avant_verification(ouvrir):
    pg = ouvrir('attente')
    pg.click('[data-mv="voir"]')
    pg.wait_for_selector('#mv-m')
    pg.click('.dlg details:has(#mv-v) summary')
    assert pg.is_disabled('[data-r="autre"]')
    pg.select_option('#mv-v', 'complet')
    assert not pg.is_visible('#mv-m') and not pg.is_visible('.dlg button[type="submit"]')
    pg.select_option('#mv-v', '')
    assert pg.is_visible('#mv-m')
    pg.select_option('#mv-v', 'complet')
    pg.click('[data-r="autre"]')
    pg.wait_for_function("document.querySelector('.mv-choix')?.textContent?.includes('redémarre complètement')")


def test_machine_muette_dite_en_interruption_puis_retrouvee(ouvrir):
    """Une machine éteinte peut ne plus rien répondre du tout : le relevé a sa limite. Écran quitté pendant la coupure puis
    rouvert : l'opération est toujours suivie. Au retour, l'annulation d'avant le redémarrage n'est plus annoncée."""
    pg = ouvrir('annulee')
    assert 'annulée' in pg.inner_text('.mv-vif')
    pg.click('[data-mv="redem"]')
    pg.wait_for_selector('#mv-m')
    pg.evaluate("window.muet = false; window.pont = (c, o) => c.endsWith('/redemarrage') ? Promise.resolve({}) : window.muet ? new Promise((_, n) => o.signal.addEventListener('abort', () => n(new DOMException('x', 'AbortError')))) : undefined; " + PONT)
    preuve(pg)
    pg.wait_for_selector('.dlg', state='detached')
    pg.evaluate('muet = true')
    pg.wait_for_function("document.querySelector('.mv-vif')?.textContent.includes('Interruption en cours')", timeout=20000)
    pg.evaluate("location.hash = '#/ports'")
    pg.wait_for_selector('.mv', state='detached')
    pg.evaluate("location.hash = '#/immuable'")
    pg.wait_for_selector('.mv-vif .attente')
    assert pg.evaluate('VOIES.enCours()')
    pg.evaluate("muet = false; const p = pont; window.pont = async (c, o) => { const r = await p(c, o); if (r !== undefined) return r; if (c.endsWith('/voie')) return Object.assign(await a0(c, o), { boot_id: 'z', demarre_ts: Date.now() / 1000 }); }; 0")
    pg.wait_for_function("document.querySelector('.mv-vif')?.textContent.includes('La machine a redémarré')", timeout=20000)
    assert not pg.evaluate('VOIES.enCours()') and 'annulée' not in pg.inner_text('.mv-vif')


def test_reponse_perdue_pas_dite_en_echec(ouvrir):
    pg = ouvrir('attente')
    pg.click('[data-mv="voir"]')
    pg.wait_for_selector('#mv-m')
    pg.evaluate("window.pont = async (c, o) => { if (c.endsWith('/activer')) { a0(c, o); throw Object.assign(new Error('x'), { status: 504 }); } }; " + PONT)
    preuve(pg)
    pg.wait_for_selector('.dlg', state='detached')
    pg.wait_for_selector('.mv-etapes li')
    pg.wait_for_selector('.mv-vif .resultat.ok', timeout=20000)


@pytest.mark.parametrize('bouton, chemin, titre', [('redem', '/redemarrage', 'peut-être demandé'), ('voir', '/activer', 'peut-être partie')])
def test_demande_jamais_partie_ne_ferme_rien(ouvrir, bouton, chemin, titre):
    """Réseau coupé à l'envoi : rien n'est annoncé comme sûr, et la demande peut être refaite tout de suite."""
    pg = ouvrir('attente')
    pg.click(f'[data-mv="{bouton}"]')
    pg.wait_for_selector('#mv-m')
    pg.evaluate(f"window.pont = async c => {{ if (c.endsWith('{chemin}')) throw Object.assign(new Error('x'), {{ status: 0 }}); }}; " + PONT)
    preuve(pg)
    pg.wait_for_selector('.dlg', state='detached')
    assert titre in pg.inner_text('.mv-vif') and "va s'arrêter" not in pg.inner_text('.mv-vif')
    pg.evaluate('VOIES.relever()')
    assert pg.is_enabled('[data-mv="redem"]') and (bouton == 'redem' or pg.is_enabled('[data-mv="voir"]'))
    if bouton == 'redem':                                # même démarrage après le délai : dit, et suivi abandonné
        pg.evaluate("const d0 = Date.now; Date.now = () => d0() + 50000; VOIES.relever(); 0")
        pg.wait_for_function('!VOIES.enCours()')
        assert "n'a pas redémarré" in pg.inner_text('body')


def test_releve_parti_avant_la_reponse_ne_compte_plus(ouvrir):
    pg = ouvrir('attente')
    pg.click('[data-mv="voir"]')
    pg.wait_for_selector('#mv-m')
    pg.evaluate("window.vieux = null; window.pont = async (c, o) => { if (c.endsWith('/voie') && !window.vieux) { const r = await a0(c, o); await new Promise(k => { window.vieux = k; }); return r; } }; " + PONT)
    pg.evaluate('VOIES.relever(); 0')
    pg.wait_for_function('!!window.vieux')
    preuve(pg)
    pg.wait_for_selector('.mv-etapes li')
    pg.evaluate('vieux(); 0')
    pg.evaluate('new Promise(r => setTimeout(r, 50))')
    assert pg.evaluate('VOIES.enCours()') and pg.locator('.mv-etapes li').count() >= 1


def test_clavier_rendu_a_la_progression(ouvrir):
    pg = ouvrir('attente')
    pg.focus('[data-mv="voir"]')
    pg.keyboard.press('Enter')
    pg.wait_for_selector('#mv-m')
    preuve(pg)
    pg.wait_for_selector('.dlg', state='detached')
    assert pg.evaluate("document.activeElement.classList.contains('mv-vif')")


def test_controle_en_cours_se_reessaie(ouvrir):
    pg = ouvrir('attente')
    pg.evaluate("let n = 0; window.pont = async c => { if (c.endsWith('/decision') && !n++) throw Object.assign(new Error('contrôle déjà en cours'), { status: 409 }); }; " + PONT)
    pg.click('[data-mv="voir"]')
    pg.click('.dlg [data-r="encore"]')
    pg.wait_for_selector('#mv-m')


def test_relecture_deja_en_cours_reprise_seule(ouvrir):
    pg = ouvrir('attente')
    pg.evaluate("let n = 0; window.pont = async c => { if (c.endsWith('/decision') && !n++) throw Object.assign(new Error('x'), { status: 409, cle: 'voie.lecture_en_cours' }); }; " + PONT)
    pg.click('[data-mv="voir"]')
    pg.wait_for_selector('#mv-m', timeout=10000)


def test_cases_et_clavier_gardes_quand_l_etat_change(ouvrir):
    pg = ouvrir('attente')
    pg.click('details[data-id="reglages"] summary')
    pg.uncheck('[data-voie="soft_reboot"]')
    pg.evaluate("window.pont = async (c, o) => { if (c.endsWith('/voie')) return Object.assign(await a0(c, o), { occupe: ['relevé en cours'] }); }; " + PONT)
    pg.evaluate('VOIES.relever()')
    pg.wait_for_function("document.querySelector('.mv-corps')?.textContent.includes('Relevé en cours')")
    assert not pg.is_checked('[data-voie="soft_reboot"]') and pg.evaluate('document.activeElement.dataset.voie') == 'soft_reboot'


@pytest.mark.parametrize('suivi, dit, pas_dit', [
    ({'voie': 'services', 'resultat': 'repli', 'raison': 'interrompue avant la bascule'}, 'Redémarrage complet.', 'sans redémarrage'),
    ({'voie': 'complet', 'resultat': 'annulee', 'raison': 'redémarrage refusé par systemd', 'repli': 'pas prêt'}, 'refusé par systemd', 'Pas prêt'),
    ({'voie': 'services', 'resultat': 'reussie', 'cible': {'couche': 'liberer', 'nom': 'exemple', 'de': '1', 'version': '1.4.1'}}, 'Emplacement libéré', 'En service'),
    ({'voie': 'services', 'resultat': 'reussie', 'raison': 'seuls des fichiers changent'}, 'En service', 'seuls des')])
def test_resultat_exact(ouvrir, suivi, dit, pas_dit):
    pg = ouvrir('rien')
    s = {'id': 'q', 'cible': {'couche': 'appli', 'nom': 'exemple', 'de': '1.4.0', 'version': '1.4.1'}, 'etapes': []} | suivi
    pg.evaluate(f"window.pont = async (c, o) => {{ if (c.endsWith('/voie')) return Object.assign(await a0(c, o), {{ suivi: Object.assign({json.dumps(s)}, {{ fin: Date.now() / 1000 }}) }}); }}; " + PONT)
    pg.evaluate('VOIES.relever()')
    pg.wait_for_selector('.mv-vif .resultat')
    texte = pg.inner_text('.mv-vif')
    assert dit in texte and pas_dit not in texte


def test_textes_du_moteur_echappes(ouvrir):
    pg = ouvrir('attente')
    pg.evaluate("""const x = '<img src=x onerror="window.pirate=1">'; const a = api;
      window.api = async (c, o) => { const r = await a(c, o); if (c.endsWith('/voie')) Object.assign(r, { occupe: [x], bloques: [x], a_prouver: x,
        attente: { couche: 'appli', nom: x, de: x, version: x }, suivi: { id: 'z', voie: x, cible: { nom: x, de: x, version: x }, resultat: 'en_cours', etapes: [{ nom: x, ts: 1 }] },
        historique: [{ cible: { nom: x }, voie: x, resultat: x, repli: x, fin: 1 }] });
        if (c.endsWith('/decision')) Object.assign(r, { raison: x, ecartees: [{ voie: x, raison: x }] }); return r; };
      VOIES.alertes({ 'exemple-maj-retenue': { titre: x, message: x } }); VOIES.relever();""")
    pg.wait_for_function("document.querySelector('.mv-corps')?.textContent.includes('<img')")
    pg.wait_for_function("document.querySelector('.mv-vif')?.textContent.includes('<img')")
    pg.click('[data-mv="redem"]')
    pg.wait_for_selector('#mv-f')
    assert pg.locator('.mv img, .dlg img').count() == 0 and pg.evaluate('window.pirate') is None


def test_une_capture_n_efface_rien():
    s = (WEB.parents[1] / 'tools' / 'captures-voies.py').read_text(encoding='utf-8')
    assert 'TemporaryDirectory' in s and not re.search(r'rmtree|unlink|\bremove\(', s)
