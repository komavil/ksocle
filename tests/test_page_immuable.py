# SPDX-License-Identifier: AGPL-3.0-or-later
"""Page « Système immuable » (ksocle/web/appliance/immuable.js, servie à toutes les appliances) rendue hors navigateur par
node, avec un état simulé de GET /api/v1/immuable : les deux images signées, socle et appli (versions, bascule de la bonne
image, refus, socle seul, attente, fenêtre de support), étapes d'une mise à jour, liaison du disque de données à la machine (UUID et jeton de
liaison, UUID seul, pas encore lié, disque refusé au démarrage, plusieurs disques candidats), configuration signée
(clé de signature absente, disque de données absent ou refusé, dernier enregistrement en échec), en français et en
anglais. Les textes venus du système (erreur d'un enregistrement, refus d'une image) doivent sortir échappés, jamais
comme du HTML."""
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

ICI = Path(__file__).resolve().parent
PAGE = ICI.parent / "ksocle" / "web" / "appliance" / "immuable.js"
NOM_APPLI = "konfora"
UUID = "0f3c2a1e-6b7d-4c58-9a10-5e2d7b8c9f41"
ETAT = {"actif": True, "hostname": "appli-01a", "version": "1.2.3", "essai": False, "secours": False, "propres": [],
        "emplacements": [{"partition": "/dev/sda2", "version": "1.2.3", "en_service": True},
                         {"partition": "/dev/sda3", "vide": True}],
        "integrite": {"ok": True, "ts": 1798000000}, "alertes": {}, "acces": {"mot_de_passe": False, "cles": []},
        "conf": {"partition": "/dev/sda5", "taille": 268435456, "libre": 200000000},
        "donnees": {"partition": "/dev/sdb1", "taille": 21474836480, "libre": 20000000000, "lie": UUID, "jeton": True,
                    "refuse": None, "candidats": 1},
        "config": {"n": 3, "refusees": [], "cle_absente": False, "indisponible": False, "echec_enregistrement": None}}
ETAT["deux_images"] = {
    "images": [
        {"couche": "socle", "nom": "socle", "version": "0.0.2", "roothash": "a" * 64, "partition": "/dev/sda2", "niveau": "1",
         "noyau": "6.12.74+deb13-amd64", "verification_s": 4, "essai": False, "autre_version": "0.0.1"},
        {"couche": "appli", "nom": "konfora", "version": "1.8.0", "ksocle": "0.6.0", "roothash": "b" * 64,
         "partition": "/dev/sda6", "verification_s": 2, "origine": "actif", "actif": "1.8.0", "essai": None,
         "autre_version": "1.7.0", "refus": None, "refus_demarrage": None,
         "emplacements": [{"partition": "/dev/sda6", "version": "1.8.0", "vide": False, "en_service": True},
                          {"partition": "/dev/sda8", "version": "1.7.0", "vide": False, "en_service": False}],
         "socle_min": "0.0.1", "socle_max": "0.0.9", "noyaux": [], "repris": []}],
    "socle_seul": False, "produit": "konfora", "paire": "0.0.2:1.8.0", "paire_valide": True, "support": "courante",
    "paires": {"serie": 3, "courante": "0.0.2:1.8.0", "liste": ["0.0.1:1.7.0", "0.0.2:1.7.0", "0.0.2:1.8.0"]},
    "en_attente": [], "compatibilite": {"ok": True, "detail": "conforme"}, "regeneration_s": 1}
ETAPES = [{"couche": "socle", "nom": "socle", "de": "0.0.2", "vers": "0.0.3", "paire": "0.0.3:1.8.0", "valide_au_banc": True},
          {"couche": "appli", "nom": "konfora", "de": "1.8.0", "vers": "1.9.0", "paire": "0.0.3:1.9.0", "valide_au_banc": True}]
PLAN = {"courante": "0.0.2:1.8.0", "cible": "0.0.3:1.9.0", "nouvelle": "0.0.3:1.9.0", "etapes": ETAPES, "erreur": None,
        "chemin": "2 étapes, 2 redémarrages", "support": "precedente", "en_attente": []}
VERSIONS = [{"n": 3, "valide": True, "raison": None, "courante": True, "ts": 1798000000, "auteur": "admin", "motif": "essai"}]

HARNAIS = r"""
const fs = require('fs');
const [page, langue, etat, versions] = [process.argv[1], process.argv[2], JSON.parse(process.argv[3]), JSON.parse(process.argv[4])];
// scénario facultatif : { verif : réponse de maj/verifier, source, clic : expression du bouton à cliquer, passe : tours }
const scenario = process.argv[5] ? JSON.parse(process.argv[5]) : null;
const appels = [];
global.window = global;
global.LANGUE = langue;
global.I18N = { fr: { 'commun.annuler': 'Annuler', 'commun.confirmer': 'Confirmer', 'mv.fenetre': 'Mise en service' }, en: { 'mv.fenetre': 'Putting into service', 'commun.annuler': 'Cancel', 'commun.confirmer': 'Confirm' } };
global.t = (cle, p) => { let s = I18N[LANGUE][cle]; if (s === undefined) s = '??' + cle + '??';
  return p ? s.replace(/\{(\w+)\}/g, (m, k) => (p[k] !== undefined ? p[k] : m)) : s; };
global.esc = v => String(v === null || v === undefined ? '' : v).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
global.ICA = new Proxy({}, { get: () => '<svg class="ico"></svg>' });
global.SOCLE = { appli: 'konfora' };
global.toast = () => {};
global.executer = async (b, fn) => fn();
global.SOCLE_MENU = [{ route: 'updates' }];
global.SOCLE_ECRANS = {};
global.MutationObserver = class { observe() {} };
const zone = { innerHTML: '', addEventListener() {} };
const faux = () => ({ ecoute: {}, addEventListener(type, fn) { this.ecoute[type] = fn; }, value: '', files: [], dataset: {}, hidden: false, textContent: '', innerHTML: '', replaceChildren() {} });
const elements = {};
global.document = { documentElement: {}, getElementById: () => null, querySelector: () => null };
global.$ = (s) => (s === '#im-zone' ? zone : (elements[s] = elements[s] || faux()));
global.entetePage = x => `<h1>${esc(x)}</h1>`;
global.htmlChargement = () => '';
global.htmlErreur = ex => `<p>ERREUR ${esc(String(ex))}</p>`;
global.estAnnulation = () => false;
const panneau = { crees: 0, alertes: null, enCours: false };
global.panneauVoies = () => { panneau.crees += 1; return { el: { contains: () => false }, enCours: () => panneau.enCours, alertes: x => { panneau.alertes = x; } }; };
global.octets = n => `${Math.round(n / 1048576)} Mio`;
global.fmtDateHeure = d => new Date(d).toISOString().slice(0, 16).replace('T', ' ');
global.quand = s => esc(fmtDateHeure(new Date(s * 1000)));
global.releve = () => {};
global.api = async (chemin, o) => {
  if (o && o.method) appels.push([o.method, chemin, o.body]);
  if (chemin === '/api/v1/immuable/maj/verifier') return scenario.verif;
  if (chemin === '/api/v1/immuable') return etat;
  if (chemin === '/api/v1/immuable/config') return { versions, courante: { n: etat.config.n, config: { syslog: '', langue: 'fr' } } };
  if (chemin === '/api/v1/immuable/maj') return { envoyes: [] };
  return [];
};
(0, eval)(fs.readFileSync(page, 'utf8').replace(/^'use strict';$/m, '').replace(/^const IMMUABLE = /m, 'var IMMUABLE = ')
  .replace(/^(async )?function (\w+)\(/gm, (m, a, n) => `globalThis.${n} = ${a || ''}function ${n}(`)
  .replace(/^const (im\w+) = /gm, 'globalThis.$1 = '));
let rafraichir = null;
SOCLE_ECRANS.immuable.fn({ set innerHTML(v) {} }, { signal: null, actif: () => true, intervalle(fn) { rafraichir = fn; } });
const pause = () => new Promise(r => setTimeout(r, 30));
const decoder = x => x.replace(/&#39;/g, "'").replace(/&quot;/g, '"').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&');
(async () => {
  await pause();
  if (!scenario) { process.stdout.write(zone.innerHTML); return; }
  const confirmations = [];
  globalThis.confirmationImmuable = async a => { confirmations.push(a); for (const [k, v] of Object.entries(scenario.champs || {})) { if (typeof v === 'boolean') $(k).checked = v; else $(k).value = v; }
    return { machine: 'm', secret: 's', form: {} }; };
  let res = '';
  if (scenario.verif) {
    if (scenario.source) { elements['#im-src'].value = scenario.source; elements['#im-src'].ecoute.change(); }
    await elements['#im-verif'].ecoute.click({ currentTarget: {} });
    res = elements['#im-maj-res'].innerHTML;
  }
  if (scenario.miseEnService) panneau.enCours = true;
  if (scenario.etatSuivant) { Object.assign(etat, scenario.etatSuivant); }
  if (scenario.rafraichir) { rafraichir(); await pause(); }
  if (scenario.clic) {
    const html = (scenario.rafraichir ? '' : res) + zone.innerHTML;
    const balise = (html.match(/<button[^>]*>[^<]*/g) || []).find(b => b.includes(scenario.clic));
    if (!balise) throw new Error('bouton introuvable : ' + scenario.clic);
    const attrs = {}, dataset = {};
    for (const m of balise.matchAll(/([\w-]+)="([^"]*)"/g)) { attrs[m[1]] = decoder(m[2]); if (m[1].startsWith('data-')) dataset[m[1].slice(5)] = decoder(m[2]); }
    const b = { dataset, textContent: decoder(balise.replace(/<[^>]*>/, '')), getAttribute: n => (n in attrs ? attrs[n] : null) };
    await zone.onclick({ target: { closest: () => b } });
  }
  let bandeau = '';
  if (scenario.bandeau) {
    global.aLeRole = () => true;
    document.querySelector = () => ({ after: b => { document.pose = b; } });
    document.createElement = () => ({ setAttribute() {}, innerHTML: '' });
    const avant = global.api;
    global.api = async (chemin, o) => (chemin === '/api/v1/immuable/acces' && !(o && o.method) ? scenario.bandeau : avant(chemin, o));
    global.setTimeout = () => 0;
    await suivreAcces();
    bandeau = document.pose ? document.pose.innerHTML : '';
  }
  process.stdout.write(JSON.stringify({ zone: zone.innerHTML, res, appels, confirmations, panneau, bandeau }));
})().catch(ex => { console.error(ex); process.exit(1); });
"""


def executer(langue, etat, versions=None, scenario=None) -> str:
    if not shutil.which("node"):
        pytest.skip("node absent")
    r = subprocess.run(["node", "-e", HARNAIS, str(PAGE), langue, json.dumps(etat), json.dumps(versions or VERSIONS),
                        *([json.dumps(scenario)] if scenario else [])],
                       capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr[-2000:]
    assert "??" not in r.stdout, "texte sans traduction : " + r.stdout[r.stdout.index("??"):][:80]
    return r.stdout


def etat_avec(deux=None, socle=None, appli=None, **modif) -> dict:
    """ETAT modifié : clés de premier niveau, puis deux_images et chacune de ses deux images."""
    etat = json.loads(json.dumps(ETAT))
    for k, v in modif.items():
        etat[k].update(v)
    d = etat["deux_images"]
    d.update(deux or {})
    d["images"][0].update(socle or {})
    d["images"][1].update(appli or {})
    return etat


def rendre(langue: str = "fr", versions=None, **modif) -> str:
    return executer(langue, etat_avec(**modif), versions)


def jouer(scenario: dict, langue: str = "fr", **modif) -> dict:
    return json.loads(executer(langue, etat_avec(**modif), scenario=scenario))


def rangees(h: str) -> list[str]:
    """Lignes Socle et Appli du tableau des images."""
    return re.findall(r'<tr><th scope="row">.*?</tr>', h, re.S)


def bouton(h: str, marque: str) -> str:
    return next(b for b in re.findall(r"<button[^>]*>", h) if marque in b)


def test_deux_lignes_socle_et_appli():
    h = rendre()
    socle, appli = rangees(h)
    assert "Socle</th>" in socle and "0.0.2" in socle and "Noyau 6.12.74+deb13-amd64" in socle and "ksocle" not in socle
    assert "konfora</th>" in appli and "1.8.0" in appli and "ksocle-immuable-app 0.6.0" in appli
    assert "Socle accepté : de 0.0.1 à 0.0.9" in appli
    assert all("vérifiée au démarrage" in x and "Redémarrer sur la version" in x for x in (socle, appli))
    assert h.count('<th scope="col">') == 6 and "note-warn" not in h and "note-danger" not in h
    assert "la bascule vaut pour un seul démarrage" in h and "reste en service après un démarrage sain" in h
    en = rendre("en")
    socle, appli = rangees(en)
    assert "Base</th>" in socle and "Kernel 6.12.74" in socle and "Accepted base: 0.0.1 to 0.0.9" in appli
    assert "verified at boot" in socle and "Restart on version 1.7.0" in appli
    assert "the switch lasts for a single boot" in en and "stays in service after a healthy boot" in en


def test_autre_emplacement_vide_ou_en_echec():
    vide = [{"partition": "/dev/sda8", "version": None, "vide": True, "en_service": False}]
    appli = rangees(rendre(appli={"autre_version": None, "emplacements": vide}))[1]
    assert "vide" in appli and "<button" not in appli
    etat = etat_avec(socle={"autre_version": None})
    etat["emplacements"][1] = {"partition": "/dev/sda4", "version": "0.0.3", "vide": False, "en_service": False}
    etat["dernier_echec_verification"] = "socle_0.0.3 <b>refusé</b>"
    socle = rangees(executer("fr", etat))[0]
    assert "0.0.3" in socle and "démarrage en échec" in socle and "<button" not in socle
    assert "&lt;b&gt;refusé&lt;/b&gt;" in socle and "<b>" not in socle


@pytest.mark.parametrize("couche,version,nom", [("socle", "0.0.1", "Socle"), ("appli", "1.7.0", "konfora")])
def test_bascule_envoie_la_bonne_couche(couche, version, nom):
    r = jouer({"clic": f'data-basc="{couche}"'})
    assert r["appels"] == [["POST", "/api/v1/immuable/basculer",
                            {"couche": couche, "version": version, "machine": "m", "secret": "s"}]]
    assert r["confirmations"] == [f"{nom} : Redémarrer sur la version {version}"]


def test_etapes_et_premiere_etape_seulement():
    r = jouer({"verif": PLAN, "source": "envoi", "clic": "data-inst"})
    assert "Mise à jour en 2 étape(s)" in r["res"]
    assert re.findall(r"<li>(.*?)</li>", r["res"]) == ["Socle 0.0.2 → 0.0.3", "konfora 1.8.0 → 1.9.0"]
    assert r["res"].count("<button") == 1 and "Installer l&#39;étape 1 : Socle 0.0.3" in r["res"]
    assert "L&#39;étape suivante se lance après la mise en service" in r["res"]
    assert r["appels"] == [["POST", "/api/v1/immuable/maj/verifier", {"source": "envoi"}],
                           ["POST", "/api/v1/immuable/maj", {"source": "envoi", "couche": "socle", "machine": "m", "secret": "s"}]]
    r = jouer({"verif": {**PLAN, "etapes": ETAPES[1:]}, "clic": "data-inst"}, "en")
    assert "konfora 1.8.0 → 1.9.0" in r["res"] and "Install step 1: konfora 1.9.0" in r["res"]
    assert "The next step" not in r["res"] and r["appels"][1][2]["couche"] == "appli" and r["appels"][1][2]["source"] is None


def test_etapes_gardees_au_rafraichissement_oubliees_apres_redemarrage():
    r = jouer({"verif": PLAN, "source": "envoi", "rafraichir": True})
    assert "Installer l&#39;étape 1" in r["zone"] and '<option value="envoi" selected>' in r["zone"]
    apres = etat_avec(deux={"paire": "0.0.3:1.8.0"})["deux_images"]
    assert "Installer l&#39;étape 1" not in jouer({"verif": PLAN, "rafraichir": True, "etatSuivant": {"deux_images": apres}})["zone"]


def test_recherche_a_jour_ou_en_echec():
    vide = {**PLAN, "etapes": [], "nouvelle": None}
    r = jouer({"verif": vide})
    assert "À jour" in r["res"] and "<button" not in r["res"]
    assert "Up to date" in jouer({"verif": vide}, "en")["res"]
    r = jouer({"verif": {**vide, "erreur": "liste absente <script>x</script>"}})
    assert "Recherche impossible : liste absente &lt;script&gt;" in r["res"] and "<script" not in r["res"] and "À jour" not in r["res"]


def test_fichiers_a_envoyer():
    for h in (rendre(), rendre("en")):
        assert "SHA256SUMS, SHA256SUMS.gpg, socle_*.raw, socle_*.efi" in h
        assert "konfora_*.appli.raw, konfora_*.appli-verity.raw, konfora_*.manifeste, konfora_*.manifeste.sig" in h
        assert "konfora.paires, konfora.paires.sig" in h


def test_appli_refusee_au_demarrage_texte_jamais_html():
    raison = "konfora 1.9.0 : signature refusée <script>alert(1)</script>"
    h = rendre(appli={"refus": "2026-12-29T08:00:00Z " + raison, "refus_demarrage": raison})
    assert "<script" not in h and "&lt;script&gt;alert(1)&lt;/script&gt;" in h
    assert "Image de l&#39;appli refusée au démarrage : konfora 1.9.0 : signature refusée" in h and "note-danger" in h
    assert "La version 1.8.0 de konfora est en service." in h and "version refusée" in rangees(h)[1]
    en = rendre("en", appli={"refus_demarrage": raison})
    assert "Application image rejected at boot: konfora 1.9.0" in en and "<script" not in en
    # refus d'un démarrage précédent : dans la ligne de l'appli, sans alerte en haut de page
    h = rendre(appli={"refus": "2026-12-28T08:00:00Z konfora 1.9.0 : démarrage non sain à chaque essai"})
    assert "note-danger" not in h and "démarrage non sain à chaque essai" in rangees(h)[1]


def test_socle_seul():
    modif = {"deux": {"socle_seul": True, "support": "inconnue", "compatibilite": {"ok": False, "detail": "socle seul"}},
             "appli": {"version": None, "ksocle": None, "socle_min": None, "socle_max": None,
                       "refus_demarrage": "konfora 1.8.0 : image absente"}}
    h = rendre(**modif)
    assert "Démarrage sur le socle seul" in h and "Aucune image de l&#39;appli n&#39;est en service." in h
    assert "non chargée" in rangees(h)[1] and "vérifiée au démarrage" not in rangees(h)[1]
    assert "non conforme" in h and "disabled" in bouton(h, 'data-basc="socle"')
    assert "Started on the base only" in rendre("en", **modif)
    assert "disabled" in bouton(jouer({"verif": PLAN, "rafraichir": True}, **modif)["zone"], "data-inst")


def test_image_en_attente_de_redemarrage_ou_de_validation():
    redem = {"deux": {"en_attente": ["konfora 1.9.0"]},
             "appli": {"essai": {"version": "1.9.0", "restants": 2}, "autre_version": "1.9.0"}}
    h = rendre(**redem)
    assert "konfora 1.9.0 : image en attente de mise en service." in h and "Aucune autre mise à jour ni bascule" in h
    assert "à mettre en service" in rangees(h)[1] and "essai à confirmer" not in h
    assert all("disabled" in bouton(h, f'data-basc="{c}"') for c in ("socle", "appli"))
    assert "konfora 1.9.0: image waiting to be put into service." in rendre("en", **redem)
    assert "disabled" in bouton(jouer({"verif": {**PLAN, "en_attente": ["konfora 1.9.0"]}})["res"], "data-inst")
    valid = {"deux": {"en_attente": ["konfora 1.8.0"]}, "appli": {"essai": {"version": "1.8.0", "restants": 1}}}
    h = rendre(**valid)
    assert "konfora 1.8.0 : image à l&#39;essai, en attente de validation." in h and "essai à confirmer" in rangees(h)[1]
    h = rendre(deux={"en_attente": ["socle 0.0.2"]}, socle={"essai": True})
    assert "Socle 0.0.2 : image à l&#39;essai" in h and "essai à confirmer" in rangees(h)[0]
    h = rendre(deux={"en_attente": ["socle 0.0.3"]}, socle={"autre_version": "0.0.3"})
    assert "Socle 0.0.3 : image en attente de mise en service." in h


@pytest.mark.parametrize("support,ton,fr,en", [
    ("courante", "ok", "courante", "current"), ("precedente", "ok", "précédente", "previous"),
    ("ancienne", "warn", "ancienne, à mettre à jour", "old, update required"), ("inconnue", "warn", "inconnue", "unknown")])
def test_fenetre_de_support(support, ton, fr, en):
    assert f'<span class="pill pill-{ton}">{fr}</span>' in rendre(deux={"support": support})
    assert f'<span class="pill pill-{ton}">{en}</span>' in rendre("en", deux={"support": support})


def test_sans_deux_images():
    for valeur in ("absent", None):
        etat = etat_avec()
        etat["deux_images"] = None
        if valeur == "absent":
            del etat["deux_images"]
        h = executer("fr", etat)
        assert "État des deux images indisponible." in h and "1.2.3" in h and "ERREUR" not in h
        assert "Status of the two images unavailable." in executer("en", etat)


def test_textes_francais_et_anglais_complets():
    src = PAGE.read_text(encoding="utf-8")
    fr, en = src.split("Object.assign(I18N.en, {")
    cles = [set(re.findall(r"'(im\.\w+)': ", x.split("\n});")[0])) for x in (fr, en)]
    assert cles[0] == cles[1] and len(cles[0]) > 100


def test_lie_par_uuid_et_jeton():
    h = rendre()
    assert "Disque de données lié à la machine" in h and "lié par l&#39;UUID et le jeton de liaison" in h
    assert f"UUID {UUID}" in h and "pill-ok" in h and "note-danger" not in h
    assert "le jeton n&#39;est jamais affiché" in h
    en = rendre("en")
    assert "Data disk bound to the machine" in en and "bound by the UUID and the binding token" in en
    assert "the token is never shown" in en


def test_lie_par_uuid_seul_puis_pas_encore_lie():
    h = rendre(donnees={"jeton": False})
    assert '<span class="pill pill-warn">lié par l&#39;UUID seul</span>' in h
    assert "Le jeton de liaison est posé au prochain démarrage" in h and "note-danger" not in h
    assert "bound by the UUID only" in rendre("en", donnees={"jeton": False})
    h = rendre(donnees={"jeton": False, "lie": None})
    assert '<span class="pill pill-warn">pas encore lié</span>' in h and "UUID " not in h
    assert "not bound yet" in rendre("en", donnees={"jeton": False, "lie": None})


def test_disque_refuse_au_demarrage():
    refuse = {"partition": None, "taille": None, "libre": None, "refuse": "/dev/sdc1"}
    h = rendre(donnees=refuse, config={"n": None, "refusees": [1, 2, 3], "indisponible": True})
    assert '<span class="pill pill-danger">refusé au démarrage</span>' in h
    assert "Disque de données refusé au démarrage : /dev/sdc1 porte" in h and "socle lier-donnees --forcer" in h
    assert "/dev/sdc1 : jeton de liaison absent ou différent, disque non monté." in h
    assert "Disque de données absent ou refusé : la configuration signée ne peut pas être vérifiée." in h
    assert "3 version(s) présente(s), aucune appliquée" in h and "absent : état en RAM" in h
    en = rendre("en", donnees=refuse, config={"n": None, "refusees": [1, 2, 3], "indisponible": True})
    assert "rejected at boot" in en and "Data disk missing or rejected: the signed configuration cannot be verified." in en


def test_plusieurs_disques_candidats():
    h = rendre(donnees={"jeton": False, "candidats": 2})
    assert '<span class="pill pill-danger">2 disques candidats</span>' in h
    assert "2 disques pouvaient être pris pour le disque de données à ce démarrage." in h and "note-danger" in h
    assert "2 candidate disks" in rendre("en", donnees={"jeton": False, "candidats": 2})
    assert "disques candidats" not in rendre(donnees={"candidats": 1})


def test_cle_de_signature_absente():
    versions = [{"n": 2, "valide": False, "raison": "cle_absente", "courante": True, "ts": 1798000000, "auteur": "a", "motif": ""},
                {"n": 1, "valide": False, "raison": "signature", "courante": False, "ts": 1797000000, "auteur": "a", "motif": ""}]
    h = rendre(versions=versions, config={"n": None, "refusees": [2, 1], "cle_absente": True})
    assert "Clé de signature de la configuration absente du disque de données (disque neuf ou remplacé)." in h
    assert "2 version(s) enregistrée(s) ne peuvent plus être vérifiées" in h
    assert '<span class="pill pill-danger">absente du disque de données</span>' in h
    assert '<span class="pill pill-warn">invérifiable</span>' in h and '<span class="pill pill-danger">refusée</span>' in h
    en = rendre("en", versions=versions, config={"n": None, "refusees": [2, 1], "cle_absente": True})
    assert "Configuration signing key missing from the data disk (new or replaced disk)." in en
    assert "cannot be verified" in en and "missing from the data disk" in en


def test_enregistrement_en_echec_texte_jamais_html():
    ech = {"ts": 1798003600, "depuis": 1798000000, "echecs": 4, "derniere_version": 3,
           "erreur": "écriture refusée <img src=x onerror=alert(1)> \"fin\""}
    h = rendre(config={"echec_enregistrement": ech})
    assert "<img" not in h and "&lt;img src=x onerror=alert(1)&gt; &quot;fin&quot;" in h
    assert "Le dernier enregistrement de la configuration a échoué : écriture refusée" in h
    assert "(4 essai(s))" in h and "c&#39;est la version 3 qui serait réappliquée" in h
    assert "Erreur d&#39;enregistrement" in h and "4 essai(s), dernier le " in h and "en échec depuis le " in h
    en = rendre("en", config={"echec_enregistrement": ech})
    assert "<img" not in en and "The last save of the configuration failed: écriture refusée" in en
    assert "4 attempt(s), last on " in en and "Save error" in en
    sans = rendre(config={"echec_enregistrement": {"ts": 1798003600}})
    assert "a échoué : erreur inconnue." in sans and "(1 essai(s))" in sans


CLE = {"type": "ssh-ed25519", "empreinte": "SHA256:abc", "commentaire": "<b>poste</b>"}


def test_acces_systeme_ferme_ouvert_et_sans_mot_de_passe():
    h = rendre()
    assert "Accès système" in h and "non défini" in h and "maintenance" not in h.lower()
    assert re.search(r'data-acces="ouvrir" disabled', h) and "Définir le mot de passe root" in h and 'data-acces="fermer"' not in h
    h = rendre(acces={"mot_de_passe": True, "cles": [CLE]})
    assert re.search(r'data-acces="ouvrir">Ouvrir', h) and "&lt;b&gt;poste&lt;/b&gt;" in h and "fermés" in h
    ouvert = {"mot_de_passe": True, "ouvert": True, "ssh": True, "fin": 1798003600, "par": "chef <i>", "reseaux": ["192.0.2.0/24"]}
    h = rendre(acces=ouvert)
    assert "shell à la console et SSH" in h and "ouvert par chef &lt;i&gt;" in h and "192.0.2.0/24" in h and 'data-acces="fermer"' in h
    en = rendre("en", acces={**ouvert, "permanent": True, "fin": None, "root_par_depannage": 1798003600})
    assert "until disabled, opened by" in en and "if this was not you, change it" in en and "Close now" in en


def test_reinitialiser_dit_ce_qui_est_garde_et_demande_la_confirmation():
    h = rendre()
    assert "son journal d&#39;audit sont gardés" in h and "sans retour possible" in h
    r = jouer({"clic": "Effacer réglages et données"})
    assert r["confirmations"] == ["Effacer réglages et données"]
    assert r["appels"][-1] == ["POST", "/api/v1/immuable/reinitialiser", {"choix": "donnees", "machine": "m", "secret": "s"}]
    assert jouer({"clic": "Erase the settings"}, "en")["appels"][-1][2]["choix"] == "reglages"


def test_gestes_de_l_acces_systeme():
    """Les champs sont dans la fenêtre de confirmation ; fermer ne demande rien. Deux mots de passe différents : rien n'est envoyé."""
    ouvert = {"mot_de_passe": True, "ouvert": True, "fin": 1798003600, "par": "chef"}
    r = jouer({"clic": "Fermer maintenant"}, acces=ouvert)
    assert ["DELETE", "/api/v1/immuable/acces", None] in r["appels"] and r["confirmations"] == []
    r = jouer({"clic": 'data-acces="ouvrir"', "champs": {"#ima-duree": "8h", "#ima-ssh": True, "#ima-res": "192.0.2.0/24, 2001:db8::/64"}},
              acces={"mot_de_passe": True})
    assert r["appels"][-1] == ["POST", "/api/v1/immuable/acces", {"duree": "8h", "ssh": True, "reseaux": ["192.0.2.0/24", "2001:db8::/64"],
                                                                 "machine": "m", "secret": "s"}]
    champs = {"#ima-nouveau": "un-mot-de-passe", "#ima-encore": "un-mot-de-passe"}
    r = jouer({"clic": "Définir le mot de passe root", "champs": champs})
    assert r["appels"][-1][1:] == ["/api/v1/immuable/acces/root", {"nouveau": "un-mot-de-passe", "machine": "m", "secret": "s"}]
    assert jouer({"clic": "Définir le mot de passe root", "champs": {**champs, "#ima-encore": "autre"}})["appels"] == []
    r = jouer({"clic": "Changer les clés SSH", "champs": {"#ima-cles": "ssh-ed25519 AAAA poste\n\n"}})
    assert r["appels"][-1][2]["cles"] == ["ssh-ed25519 AAAA poste"]


def test_bandeau_acces_sur_toutes_les_pages():
    r = jouer({"bandeau": {"actif": True, "ouvert": True, "ssh": True, "permanent": True, "par": "<b>chef</b>"}})
    assert "SSH actif" in r["bandeau"] and "&lt;b&gt;chef" in r["bandeau"] and "#/immuable" in r["bandeau"]
    assert "System access open (console shell)" in jouer({"bandeau": {"actif": True, "ouvert": True, "fin": 1798003600, "par": "x"}}, "en")["bandeau"]
    assert jouer({"bandeau": {"actif": True, "ouvert": False}})["bandeau"] == ""
    src = (PAGE.parents[1] / "socle" / "socle.js").read_text(encoding="utf-8")
    assert "typeof suivreAcces === 'function'" in src


def test_carte_mise_en_service_gardee_et_page_figee_pendant_la_coupure():
    """Un seul panneau pour tout l'écran (il garde la progression), les alertes lui sont données, et la page ne se recharge
    pas pendant une mise en service : le service est peut-être arrêté."""
    alerte = {f"{NOM_APPLI}-maj-retenue": {"titre": "Mise à jour retenue", "message": "x", "niveau": "warn"}}
    etat = {**etat_avec(), "alertes": alerte}
    assert 'id="im-voies"' in executer("fr", etat)
    r = json.loads(executer("fr", etat, scenario={"rafraichir": True, "etatSuivant": {"hostname": "suivant"}}))
    assert r["panneau"]["crees"] == 1 and r["panneau"]["alertes"] == alerte
    suite = {"rafraichir": True, "etatSuivant": {"alertes": {}}}
    assert json.loads(executer("fr", etat, scenario=suite))["panneau"]["alertes"] == {}
    assert json.loads(executer("fr", etat, scenario={**suite, "miseEnService": True}))["panneau"]["alertes"] == alerte


ECART = {"n": 3, "nombre": 4, "ts": 1798000000, "ecarts": [{"reglage": "syslog", "avant": "192.0.2.5", "apres": "192.0.2.9 <b>"},
                                                         {"reglage": "langue", "avant": "fr", "apres": None}]}


@pytest.mark.parametrize("langue,titre,absent,reste", [
    ("fr", "4 réglage(s) en service différent(s) de la version signée 3.", "absent", "2 autre(s)"),
    ("en", "4 running setting(s) differ from signed version 3.", "missing", "2 more")])
def test_ecart_de_configuration_montre(langue, titre, absent, reste):
    h = rendre(langue, config={"ecart": ECART})
    assert titre in h and "192.0.2.5" in h and "192.0.2.9 &lt;b&gt;" in h and "192.0.2.9 <b>" not in h
    assert f"<i>{absent}</i>" in h and reste in h
    for vide in (None, {}, {**ECART, "ecarts": []}):
        assert "data-ecart" not in rendre(langue, config={"ecart": vide})


@pytest.mark.parametrize("choix", ["garder", "remettre"])
def test_ecart_garder_ou_remettre_apres_confirmation(choix):
    r = jouer({"clic": f'data-ecart="{choix}"'}, config={"ecart": ECART})
    assert [a[:2] for a in r["appels"]] == [["POST", f"/api/v1/immuable/config/{choix}"]] and len(r["confirmations"]) == 1
