# SPDX-License-Identifier: AGPL-3.0-or-later
"""ksocle.cve sans réseau : comparaison de versions (dpkg, PEP 440, semver), inventaire (dpkg-query, SBOM CycloneDX
de syft), base Debian simulée lue en flux, OSV en ligne simulé (querybatch paginé, fiches, cache) et hors ligne
(export zip / JSON), CVSS 3.1, VEX CycloneDX et OpenVEX, résumé, tri et seuil bloquant."""
import gzip
import io
import json
import shutil
import subprocess
import time
import zipfile
from pathlib import Path

import pytest

from ksocle import cve

PAIRES = [("1.0", "1.0", 0), ("1.0", "1.0-0", 0), ("1.0-1", "1.0-2", -1), ("1:0.1", "2.0", 1), ("1.0~rc1", "1.0", -1),
          ("1.0~rc1", "1.0~rc2", -1), ("1.0~~", "1.0~", -1), ("1.0a", "1.0", 1), ("1.0+b1", "1.0", 1),
          ("2.36-9+deb12u14", "2.36-9+deb12u15", -1), ("3.0.20-1~deb12u2", "3.0.20-1", -1), ("1.01", "1.1", 0),
          ("1.34.5-1+deb13u1", "1.34.9-1~deb13u1", -1), ("0.9.6e-1", "0.9.6-1", 1), ("1.2.3", "1.2.3a", -1),
          ("2:1.0", "1:9.9", 1), ("1.0-1+b1", "1.0-1.1", -1), ("7.88.1-10+deb12u5", "7.88.1-10+deb12u12", -1),
          ("1.0.0+dfsg-1", "1.0.0-1", 1), ("10", "9", 1), ("a", "b", -1), ("1.0-", "1.0", 0)]


@pytest.mark.parametrize("a,b,attendu", PAIRES)
def test_comparer_debian(a, b, attendu):
    assert cve.comparer_debian(a, b) == attendu
    assert cve.comparer_debian(b, a) == -attendu


@pytest.mark.skipif(not shutil.which("dpkg"), reason="dpkg absent")
def test_comparer_debian_comme_dpkg():
    """Même verdict que `dpkg --compare-versions` sur les paires du test et des versions réelles du tracker."""
    paires = [(a, b) for a, b, _ in PAIRES] + [("2.41-12+deb13u5", "2.41-12+deb13u6"), ("3.152", "3.152~1"),
                                                 ("1:2.38.1-5+deb12u3", "1:2.38.1-5"), ("0.0~git20200101", "0.0")]
    for a, b in paires:
        if not a or a.endswith("-"):
            continue
        attendu = 0 if subprocess.run(["dpkg", "--compare-versions", a, "eq", b]).returncode == 0 else \
            (-1 if subprocess.run(["dpkg", "--compare-versions", a, "lt", b]).returncode == 0 else 1)
        assert cve.comparer_debian(a, b) == attendu, (a, b)


def test_comparer_pypi_et_semver():
    assert cve.comparer_pypi("3.1.2", "3.1.10") < 0
    assert cve.comparer_pypi("1.0rc1", "1.0") < 0
    assert cve.comparer_pypi("2.0.post1", "2.0") > 0
    assert cve.comparer_generique("1.0.0-alpha", "1.0.0") < 0
    assert cve.comparer_generique("1.0.0-alpha.1", "1.0.0-alpha.beta") < 0
    assert cve.comparer_generique("1.2", "1.2.0") == 0
    assert cve.comparer_generique("v0.10.1", "0.9.9") > 0
    assert cve.comparer_generique("1.0.0+build.5", "1.0.0") == 0


def test_debian_release():
    assert cve.debian_release("debian-13.8") == "trixie"
    assert cve.debian_release("12") == "bookworm"
    assert cve.debian_release("trixie") == "trixie"
    assert cve.debian_release("ubuntu-24.04") == ""


def test_release_systeme(tmp_path):
    f = tmp_path / "os-release"
    f.write_text('PRETTY_NAME="Debian GNU/Linux 13 (trixie)"\nID=debian\nVERSION_ID="13"\nVERSION_CODENAME=trixie\n')
    assert cve.release_systeme(f) == "trixie"
    f.write_text('ID=alpine\nVERSION_ID=3.20\n')
    assert cve.release_systeme(f) == ""


def test_inventaire_dpkg_simule():
    sortie = ("adcli\t0.9.2-1+b1\tadcli\t0.9.2-1\tii \nlibssl3t64\t3.5.1-1\topenssl\t3.5.1-1\tii \n"
              "vieux\t1.0\tvieux\t1.0\trc \nincomplet\t1.0\n")
    vus = []
    p = cve.inventaire_dpkg(lambda cmd: vus.append(cmd) or sortie)
    assert vus[0][:2] == ["dpkg-query", "-W"]
    assert [(x["nom"], x["source"], x["version_source"]) for x in p] == [("adcli", "adcli", "0.9.2-1"),
                                                                       ("libssl3t64", "openssl", "3.5.1-1")]


def test_inventaire_image_de_lappli(tmp_path):
    (tmp_path / "kyslog.paquets").write_text("lsof lsof 4.99.4+dfsg-2+b1 4.99.4+dfsg-2\nmal formée\n")
    p = cve.inventaire_image(tmp_path)
    assert [(x["nom"], x["source"], x["version"], x["version_source"]) for x in p] == \
        [("lsof", "lsof", "4.99.4+dfsg-2+b1", "4.99.4+dfsg-2")]
    assert cve.inventaire_image(tmp_path / "absent") == []


def test_inventaire_python(tmp_path, monkeypatch):
    class D:
        def __init__(self, n, v, lieu="/opt/appli/venv/lib/python3.13/site-packages"):
            self.metadata, self.version, self.lieu = {"Name": n}, v, lieu

        def locate_file(self, x):
            return Path(self.lieu)
    p = cve.inventaire_python([D("Jinja2", "3.1.2"), D("jinja2", "3.1.2"), D("", "1"), D("httpx", "0.27.0"),
                               D("cryptography", "43.0.0", "/usr/lib/python3/dist-packages")])
    assert [(x["ecosysteme"], x["nom"], x["version"]) for x in p] == [("PyPI", "Jinja2", "3.1.2"),
                                                                      ("PyPI", "httpx", "0.27.0")]
    # interpréteur réel : une distribution hors /usr/lib/python3/dist-packages est vue (sur une VM où tout vient des
    # paquets Debian python3-*, l'inventaire de l'interpréteur serait vide : distribution posée sur sys.path)
    (tmp_path / "exemple_ksocle-1.2.3.dist-info").mkdir()
    (tmp_path / "exemple_ksocle-1.2.3.dist-info" / "METADATA").write_text(
        "Metadata-Version: 2.1\nName: exemple-ksocle\nVersion: 1.2.3\n", encoding="utf-8")
    monkeypatch.syspath_prepend(str(tmp_path))
    assert ("PyPI", "exemple-ksocle", "1.2.3") in [(x["ecosysteme"], x["nom"], x["version"])
                                                   for x in cve.inventaire_python()]


def bom():
    """SBOM tel que syft le produit (purl deb avec upstream et distro) + crates, npm, PyPI, composant sans purl."""
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [
        {"type": "library", "bom-ref": "r1", "name": "libssl3t64",
         "purl": "pkg:deb/debian/libssl3t64@3.5.1-1?arch=amd64&distro=debian-13.8&upstream=openssl%403.5.1-1"},
        {"type": "library", "name": "acl", "purl": "pkg:deb/debian/acl@2.3.2-2%2Bb1?arch=amd64&distro=debian-13.8"},
        {"type": "library", "bom-ref": "r2", "name": "time", "purl": "pkg:cargo/time@0.1.0"},
        {"type": "library", "name": "core", "purl": "pkg:npm/%40angular/core@1.0.0", "components": [
            {"type": "library", "name": "lodash", "purl": "pkg:npm/lodash@4.17.15"}]},
        {"type": "library", "name": "jinja2", "purl": "pkg:pypi/jinja2@3.1.2"},
        {"type": "library", "name": "pillow", "purl": "pkg:pypi/pillow@11.1.0", "properties": [
            {"name": "syft:location:0:path", "value": "/usr/lib/python3/dist-packages/pillow-11.1.0.dist-info/METADATA"}]},
        {"type": "library", "name": "appli", "purl": "pkg:pypi/appli-vendue@1.0", "properties": [
            {"name": "syft:location:0:path", "value": "/usr/lib/python3/dist-packages/kstore/_v/x.dist-info/METADATA"}]},
        {"type": "file", "name": "/usr/bin/x"},
        {"type": "library", "name": "inconnu", "purl": "pkg:generic/x@1"}]}


def test_lire_sbom():
    b = bom()
    b["components"].append({"type": "library", "name": "ubuntu-pkg", "purl": "pkg:deb/ubuntu/zz@1.0"})
    p, info = cve.lire_sbom(b)
    assert info == {"release": "trixie", "non_identifies": 2, "composants": 11, "python_debian": 1,
                    "systeme_non_couvert": {"deb/ubuntu": 1}}
    assert not any(x["nom"] == "pillow" for x in p)          # python3-pil de Debian : suivi par le tracker
    assert any(x["nom"] == "appli-vendue" for x in p)         # copie figée dans l'appli : comparée à OSV
    d = {(x["ecosysteme"], x["nom"]): x for x in p}
    assert d[("debian", "libssl3t64")]["source"] == "openssl" and d[("debian", "libssl3t64")]["version_source"] == "3.5.1-1"
    assert d[("debian", "acl")]["version"] == "2.3.2-2+b1" and d[("debian", "acl")]["version_source"] == "2.3.2-2"
    assert ("npm", "@angular/core") in d and ("npm", "lodash") in d and ("crates.io", "time") in d
    assert not any(x["nom"] == "zz" for x in p)
    with pytest.raises(cve.ErreurCve):
        cve.lire_sbom({"spdxVersion": "SPDX-2.3"})


def test_lire_purl():
    assert cve.lire_purl("pkg:maven/org.apache/log4j-core@2.14.1")["namespace"] == "org.apache"
    assert cve.lire_purl("pas-un-purl") is None
    assert cve.lire_purl("pkg:x") is None


# ---------------------------------------------------------------------- base Debian simulée
BASE = {
    "openssl": {
        "CVE-2026-0001": {"description": "Débordement dans X", "releases": {
            "trixie": {"status": "resolved", "fixed_version": "3.5.4-1~deb13u1", "urgency": "high"},
            "bookworm": {"status": "resolved", "fixed_version": "3.0.17-1~deb12u3", "urgency": "high"}}},
        "CVE-2026-0002": {"description": "Ancien", "releases": {
            "trixie": {"status": "resolved", "fixed_version": "3.0.0-1", "urgency": "medium"}}},
        "CVE-2026-0003": {"description": "Pas concerné", "releases": {
            "trixie": {"status": "resolved", "fixed_version": "0", "urgency": "unimportant"}}},
        "CVE-2026-0004": {"description": "Ouvert", "releases": {
            "trixie": {"status": "open", "urgency": "not yet assigned", "nodsa": "Minor issue",
                       "nodsa_reason": "postponed"}}},
        "CVE-2026-0005": {"description": "Autre version seulement", "releases": {
            "bookworm": {"status": "open", "urgency": "low"}}},
    },
    "acl": {"TEMP-0000000-ABCDEF": {"releases": {"trixie": {"status": "open", "urgency": "unimportant"}}}},
    "absent": {"CVE-2026-0009": {"releases": {"trixie": {"status": "open", "urgency": "high"}}}},
}


def ecrire_base(chemin: Path, gz=True):
    brut = json.dumps(BASE, indent=1).encode()
    chemin.write_bytes(gzip.compress(brut) if gz else brut)
    return chemin


@pytest.mark.parametrize("gz", [True, False])
def test_analyser_debian(tmp_path, gz):
    base = ecrire_base(tmp_path / "debian.json.gz", gz)
    paquets, _ = cve.lire_sbom(bom())
    c = {x["id"]: x for x in cve.analyser_debian(paquets, base, "trixie")}
    assert set(c) == {"CVE-2026-0001", "CVE-2026-0004", "TEMP-0000000-ABCDEF"}
    a = c["CVE-2026-0001"]
    assert (a["paquet"], a["binaires"], a["version"], a["corrigee"], a["severite"], a["statut"]) == \
        ("openssl", ["libssl3t64"], "3.5.1-1", "3.5.4-1~deb13u1", "haute", "correctif_publie")
    assert a["lien"] == "https://security-tracker.debian.org/tracker/CVE-2026-0001"
    o = c["CVE-2026-0004"]
    assert o["statut"] == "sans_correctif" and o["corrigee"] == "" and o["severite"] == "inconnue"
    assert o["detail"] == [{"cle": "nodsa", "texte": "Minor issue", "raison": "postponed"}]
    assert c["TEMP-0000000-ABCDEF"]["severite"] == "basse" and c["TEMP-0000000-ABCDEF"]["detail"] == [{"cle": "sans_importance"}]
    assert cve.analyser_debian(paquets, base, "") == []
    # bookworm : 3.5.1-1 est après la correction 3.0.17-1~deb12u3 ; seule la CVE ouverte reste
    assert {x["id"] for x in cve.analyser_debian(paquets, base, "bookworm")} == {"CVE-2026-0005"}


def test_flux_debian_petits_morceaux(tmp_path, monkeypatch):
    """Lecture en flux correcte quand une valeur est coupée entre deux lectures (morceaux de 7 caractères)."""
    import io
    texte = json.dumps(BASE)
    vu = dict(cve._flux_objet(io.StringIO(texte)))
    assert vu == BASE
    orig = cve._flux_objet

    class Lent(io.StringIO):
        def read(self, n=-1):
            return super().read(7)
    assert dict(orig(Lent(texte), {"acl"})) == {"acl": BASE["acl"]}
    for mauvais in ("", "[]", '{"a": [1]}', '{"a": {"x": 1}', '{"a" {"x": 1}}'):
        with pytest.raises(cve.ErreurCve):
            list(orig(io.StringIO(mauvais)))


def test_verifier_et_nature(tmp_path):
    b = ecrire_base(tmp_path / "d.json.gz")
    assert cve.nature_fichier(b) == "debian"
    assert cve.verifier_base_debian(b) == {"paquets": 3, "releases": ["bookworm", "trixie"]}
    o = tmp_path / "o.json"
    o.write_text(json.dumps({"id": "GHSA-xxxx-yyyy-zzzz", "affected": []}))
    assert cve.nature_fichier(o) == "osv"
    o.write_text(json.dumps([FICHE]))
    assert cve.nature_fichier(o) == "osv"
    z = tmp_path / "all.zip"
    with zipfile.ZipFile(z, "w") as f:
        f.writestr("GHSA-h5c8-rqwp-cp95.json", json.dumps(FICHE))
    assert cve.nature_fichier(z) == "osv"
    x = tmp_path / "x.bin"
    x.write_bytes(b"\x00\x01binaire")
    with pytest.raises(cve.ErreurCve):
        cve.nature_fichier(x)
    vide = tmp_path / "v.json"
    vide.write_text("{}")
    with pytest.raises(cve.ErreurCve):
        cve.verifier_base_debian(vide)


# ---------------------------------------------------------------------- OSV
FICHE = {"id": "GHSA-h5c8-rqwp-cp95", "modified": "2026-09-10T03:50:00Z", "aliases": ["CVE-2024-22195", "PYSEC-2026-1473"],
         "summary": "Jinja vulnerable to HTML attribute injection",
         "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N"}],
         "database_specific": {"severity": "MODERATE"},
         "affected": [{"package": {"name": "jinja2", "ecosystem": "PyPI"},
                       "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "3.1.3"}]}]},
                      {"package": {"name": "autre", "ecosystem": "PyPI"}, "versions": ["1.0"]}]}
PYSEC = {"id": "PYSEC-2026-1473", "modified": "2026-07-07T00:00:00Z", "aliases": ["CVE-2024-22195", "GHSA-h5c8-rqwp-cp95"],
         "affected": [{"package": {"name": "jinja2", "ecosystem": "PyPI"},
                       "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "3.1.3"}]}]}]}
RUST = {"id": "RUSTSEC-2020-0071", "aliases": ["CVE-2020-26235"],
        "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:L/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:H"}],
        "affected": [{"package": {"name": "time", "ecosystem": "crates.io"},
                      "ranges": [{"type": "SEMVER", "events": [{"introduced": "0.0.0-0"}, {"fixed": "0.2.23"}]}]}]}
CRIT = {"id": "GHSA-crit-crit-crit", "aliases": ["CVE-2026-9999"], "database_specific": {"severity": "CRITICAL"},
        "affected": [{"package": {"name": "lodash", "ecosystem": "npm"},
                      "ranges": [{"type": "SEMVER", "events": [{"introduced": "4.0.0"}, {"last_affected": "4.17.20"}]}]}]}


class FauxClient:
    """Réponses OSV simulées ; garde chaque corps envoyé pour vérifier ce qui sort."""

    def __init__(self, fiches, paginer=False):
        self.fiches = {f["id"]: f for f in fiches}
        self.envois, self.lectures, self.paginer = [], [], paginer

    def json(self, url, corps=None, maximum=0):
        if corps is not None:
            self.envois.append(json.loads(json.dumps(corps)))
            res = []
            for q in corps["queries"]:
                n, v = q["package"]["name"], q["version"]
                ids = [f for f in self.fiches.values() if cve.osv_concerne(f, q["package"]["ecosystem"], n, v)[0]]
                if self.paginer and len(ids) > 1 and "page_token" not in q:
                    res.append({"vulns": [{"id": ids[0]["id"], "modified": ids[0].get("modified", "")}],
                                "next_page_token": "p2"})
                elif self.paginer and "page_token" in q:
                    res.append({"vulns": [{"id": f["id"], "modified": f.get("modified", "")} for f in ids[1:]]})
                else:
                    res.append({"vulns": [{"id": f["id"], "modified": f.get("modified", "")} for f in ids]} if ids else {})
            return {"results": res}
        vid = url.rsplit("/", 1)[1]
        self.lectures.append(vid)
        return self.fiches[vid]


def paquets_osv():
    return [cve.paquet("PyPI", "Jinja2", "3.1.2"), cve.paquet("crates.io", "time", "0.1.0"),
            cve.paquet("npm", "lodash", "4.17.15"), cve.paquet("PyPI", "sain", "1.0"),
            cve.paquet("debian", "openssl", "3.5.1-1")]


@pytest.mark.parametrize("paginer", [False, True])
def test_analyser_osv_en_ligne(paginer):
    cl = FauxClient([FICHE, PYSEC, RUST, CRIT], paginer)
    c, cache = cve.analyser_osv(paquets_osv(), cl, "https://osv.exemple.lan/")
    # ce qui sort : écosystème, nom, version — rien d'autre, jamais le paquet Debian
    for e in cl.envois:
        for q in e["queries"]:
            assert set(q) <= {"package", "version", "page_token"} and set(q["package"]) == {"ecosystem", "name"}
            assert q["package"]["ecosystem"] != "debian"
    d = {x["id"]: x for x in c}
    assert set(d) == {"CVE-2024-22195", "CVE-2020-26235", "CVE-2026-9999"}       # GHSA + PYSEC fusionnés
    j = d["CVE-2024-22195"]
    assert set(j["alias"]) == {"GHSA-h5c8-rqwp-cp95", "PYSEC-2026-1473"} and j["corrigee"] == "3.1.3"
    assert j["severite"] == "moyenne" and j["score"] == 5.4 and j["statut"] == "correctif_publie"
    assert d["CVE-2020-26235"]["severite"] == "moyenne" and d["CVE-2020-26235"]["score"] == 5.1
    assert d["CVE-2026-9999"]["severite"] == "critique" and d["CVE-2026-9999"]["statut"] == "sans_correctif"
    assert d["CVE-2026-9999"]["lien"] == "https://osv.dev/vulnerability/GHSA-crit-crit-crit"
    # second passage : fiches déjà en cache (même date de modification) -> aucune relecture
    n = len(cl.lectures)
    cve.analyser_osv(paquets_osv(), cl, "https://osv.exemple.lan", cache)
    assert len(cl.lectures) == n


def test_analyser_osv_reponse_invalide():
    class Mauvais:
        def json(self, url, corps=None, maximum=0):
            return {"results": []}
    with pytest.raises(cve.ErreurCve):
        cve.analyser_osv(paquets_osv(), Mauvais(), "https://osv.exemple.lan")


def test_analyser_osv_hors_ligne(tmp_path):
    z = tmp_path / "all.zip"
    with zipfile.ZipFile(z, "w") as f:
        for x in (FICHE, PYSEC, RUST, CRIT):
            f.writestr(f"{x['id']}.json", json.dumps(x))
        f.writestr("lisez-moi.txt", "pas du json")
        f.writestr("casse.json", "{")
    noms = {(p["ecosysteme"], cve.nom_normalise(p["ecosysteme"], p["nom"])) for p in paquets_osv()}
    fiches = cve.lire_export_osv(z, noms)
    assert {f["id"] for f in fiches} == {"GHSA-h5c8-rqwp-cp95", "PYSEC-2026-1473", "RUSTSEC-2020-0071",
                                         "GHSA-crit-crit-crit"}
    assert all(a["package"]["name"] != "autre" for f in fiches for a in f["affected"])   # réduit à l'inventaire
    c = cve.analyser_osv_local(paquets_osv(), fiches)
    assert {x["id"] for x in c} == {"CVE-2024-22195", "CVE-2020-26235", "CVE-2026-9999"}
    # version corrigée : plus d'alerte
    c = cve.analyser_osv_local([cve.paquet("PyPI", "jinja2", "3.1.3"), cve.paquet("npm", "lodash", "4.17.21")], fiches)
    assert c == []
    j = tmp_path / "v.json"
    j.write_text(json.dumps({"vulns": [FICHE]}))
    assert [f["id"] for f in cve.lire_export_osv(j)] == ["GHSA-h5c8-rqwp-cp95"]
    j.write_text("pas json")
    with pytest.raises(cve.ErreurCve):
        cve.lire_export_osv(j)


def test_osv_concerne_evenements():
    f = {"affected": [{"package": {"ecosystem": "PyPI", "name": "x"}, "ranges": [{"type": "ECOSYSTEM", "events": [
        {"introduced": "1.0"}, {"fixed": "1.5"}, {"introduced": "2.0"}, {"fixed": "2.1.1"}]}]}]}
    assert cve.osv_concerne(f, "PyPI", "x", "0.9") == (False, "1.5")
    assert cve.osv_concerne(f, "PyPI", "x", "1.2") == (True, "1.5")
    assert cve.osv_concerne(f, "PyPI", "x", "1.7")[0] is False
    assert cve.osv_concerne(f, "PyPI", "x", "2.1") == (True, "2.1.1")
    assert cve.osv_concerne(f, "PyPI", "X", "2.1.1") == (False, "")


def test_cvss3():
    assert cve._poids_cvss3("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 9.8
    assert cve._poids_cvss3("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H") == 10.0
    assert cve._poids_cvss3("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N") == 6.5
    assert cve._poids_cvss3("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N") == 0.0
    assert cve._poids_cvss3("CVSS:4.0/AV:N") is None
    assert [cve.severite_score(s) for s in (9.0, 7.0, 4.0, 0.1, 0, None)] == \
        ["critique", "haute", "moyenne", "basse", "inconnue", "inconnue"]


# ---------------------------------------------------------------------- VEX, rapport
def constats():
    base = dict(alias=[], origine="osv", binaires=[], titre="", lien="", detail=[], score=None)
    return [dict(base, id="CVE-1", ecosysteme="PyPI", paquet="jinja2", version="3.1.2", corrigee="3.1.3",
                 severite="haute", statut="correctif_publie"),
            dict(base, id="CVE-2", alias=["GHSA-2"], ecosysteme="crates.io", paquet="time", version="0.1.0",
                 corrigee="", severite="critique", statut="sans_correctif"),
            dict(base, id="CVE-3", ecosysteme="debian", paquet="openssl", binaires=["libssl3t64"], version="3.5.1-1",
                 corrigee="", severite="basse", statut="sans_correctif")]


def test_vex_cyclonedx():
    doc = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [{"bom-ref": "t", "purl": "pkg:cargo/time@0.1.0"}],
           "vulnerabilities": [
               {"id": "GHSA-2", "analysis": {"state": "not_affected", "justification": "code_not_reachable",
                                             "detail": "Fonction localtime jamais appelée."}, "affects": [{"ref": "t"}]},
               {"id": "CVE-1", "analysis": {"state": "in_triage", "justification": "inventée"},
                "affects": [{"ref": "pkg:pypi/jinja2"}]},
               {"id": "CVE-3", "analysis": {"state": "not_affected", "justification": "code_not_present"},
                "affects": [{"ref": "pkg:pypi/autre@1"}]}]}
    d = cve.lire_vex(doc)
    assert d[1]["justification"] == ""                      # justification hors liste ignorée
    c = {x["id"]: x for x in cve.appliquer_vex(constats(), d)}
    assert c["CVE-2"]["statut"] == "non_concerne"
    assert c["CVE-2"]["vex"] == {"etat": "not_affected", "justification": "code_not_reachable",
                                 "detail": "Fonction localtime jamais appelée."}
    assert c["CVE-1"]["statut"] == "correctif_publie" and c["CVE-1"]["vex"]["etat"] == "in_triage"
    assert c["CVE-3"]["statut"] == "sans_correctif" and c["CVE-3"]["vex"] is None   # autre produit


def test_vex_sans_cible_ne_masque_rien():
    """Revue A3-1 : une cible non résolue ne vaut jamais « tous les paquets » ; BOM-Link résolu par le SBOM ;
    « not_affected » sans justification ni explication écarté."""
    vex = {"bomFormat": "CycloneDX", "specVersion": "1.6", "vulnerabilities": [
        {"id": "CVE-2", "analysis": {"state": "not_affected", "justification": "code_not_reachable"},
         "affects": [{"ref": "urn:cdx:3e671687-395b-41f5-a30f-a58921a69b79/1#inconnu"}]},
        {"id": "CVE-1", "analysis": {"state": "not_affected"}, "affects": [{"ref": "pkg:pypi/jinja2"}]},
        {"id": "CVE-3", "analysis": {"state": "not_affected", "justification": "code_not_present"},
         "affects": [{"ref": "urn:cdx:3e671687-395b-41f5-a30f-a58921a69b79/1#r1"}]},
        {"id": "CVE-9\nFAUX", "analysis": {"state": "not_affected"}, "affects": [{"ref": "r1"}]}]}
    ign = []
    d = cve.lire_vex(vex, cve.refs_sbom(bom()), ign)
    assert [x["id"] for x in d] == ["CVE-3"] and len(ign) == 3
    c = {x["id"]: x for x in cve.appliquer_vex(constats(), d)}
    assert c["CVE-2"]["statut"] == "sans_correctif" and c["CVE-1"]["statut"] == "correctif_publie"
    assert c["CVE-3"]["statut"] == "non_concerne"           # r1 -> pkg:deb/debian/libssl3t64 par le SBOM
    ov = {"@context": "https://openvex.dev/ns/v0.2.0", "statements": [
        {"vulnerability": {"name": "CVE-2"}, "products": [{"@id": "pkg:oci/image@sha256%3Aab"}],
         "status": "not_affected", "justification": "component_not_present"},
        {"vulnerability": {"name": "CVE-3"}, "products": [{"@id": "pkg:oci/image@sha256%3Aab", "subcomponents": [
            {"@id": "pkg:deb/debian/libssl3t64"}]}], "status": "not_affected",
         "justification": "vulnerable_code_not_present"}]}
    ign = []
    d = cve.lire_vex(ov, {}, ign)
    assert [x["id"] for x in d] == ["CVE-3"] and ign == ["CVE-2"]


def test_vex_openvex():
    doc = {"@context": "https://openvex.dev/ns/v0.2.0", "@id": "https://exemple.lan/vex-1", "author": "exemple",
           "timestamp": "2026-12-27T00:00:00Z", "statements": [
               {"vulnerability": {"name": "CVE-3"}, "products": [{"@id": "pkg:deb/debian/libssl3t64"}],
                "status": "not_affected", "justification": "vulnerable_code_not_in_execute_path",
                "impact_statement": "Module non chargé."},
               {"vulnerability": {"name": "CVE-1"}, "status": "affected"}]}
    c = {x["id"]: x for x in cve.appliquer_vex(constats(), cve.lire_vex(doc))}
    assert c["CVE-3"]["statut"] == "non_concerne" and c["CVE-3"]["vex"]["detail"] == "Module non chargé."
    assert c["CVE-1"]["statut"] == "correctif_publie"
    with pytest.raises(cve.ErreurCve):
        cve.lire_vex({"foo": 1})


def test_resume_tri_bloquants():
    c = constats()
    c[1]["statut"] = "non_concerne"
    t = cve.trier(c)
    assert [x["id"] for x in t] == ["CVE-1", "CVE-3", "CVE-2"]
    r = cve.resume(c)
    assert (r["critique"], r["haute"], r["basse"], r["non_concerne"], r["total"], r["a_traiter"]) == (0, 1, 1, 1, 3, 2)
    assert [x["id"] for x in cve.bloquants(c, "haute")] == ["CVE-1"]
    assert cve.bloquants(c, "critique") == [] and cve.bloquants(c, "aucun") == []
    assert len(cve.bloquants(c, "basse")) == 2


def test_valider_url():
    assert cve.valider_url(" https://miroir.exemple.lan/json ", "x") == "https://miroir.exemple.lan/json"
    for mauvais in ("ftp://a", "https://", "https://u:p@h/", "javascript:alert(1)", "https://h/#f", "https://h /x",
                    "", None, "https://" + "a" * 300):
        with pytest.raises(cve.ErreurCve):
            cve.valider_url(mauvais, "x")


def test_client_sans_reseau_refuse_redirection(monkeypatch):
    """Le client ne suit pas les redirections (gestionnaire dédié) et borne la taille lue."""
    import io
    h = cve._SansRedirection()
    assert h.redirect_request(None, None, 302, "", {}, "https://ailleurs") is None

    class R(io.BytesIO):
        pass
    with pytest.raises(cve.ErreurCve):
        cve._lire_borne(R(b"x" * (3 << 20)), 2 << 20)
    assert cve._lire_borne(R(b"abc"), 10) == b"abc"


def test_cve_dans_les_deux_profils():
    import ksocle
    assert 'cve' in ksocle.modules('client') and 'cve' in ksocle.modules('local')


# ---------------------------------------------------------------------- outil de la chaîne de publication
def _outil():
    import importlib.util
    f = Path(__file__).resolve().parents[1] / "tools" / "scan-cve-sbom.py"
    spec = importlib.util.spec_from_file_location("scan_cve_sbom", f)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def test_outil_scan_hors_ligne(tmp_path, capsys):
    outil = _outil()
    sb = tmp_path / "sbom.cdx.json"
    sb.write_text(json.dumps(bom()))
    deb = ecrire_base(tmp_path / "json.gz")
    z = tmp_path / "all.zip"
    with zipfile.ZipFile(z, "w") as f:
        for x in (FICHE, RUST, CRIT):
            f.writestr(f"{x['id']}.json", json.dumps(x))
    commun = [str(sb), "--hors-ligne", "--debian-base", str(deb), "--osv-export", str(z)]
    js, md = tmp_path / "r.json", tmp_path / "r.md"
    # critique (lodash) + haute (openssl) : bloquant au seuil « haute »
    assert outil.main(commun + ["--json", str(js), "--markdown", str(md)]) == 1
    r = json.loads(js.read_text())
    assert r["bloquants"] == 2 and r["release"] == "trixie" and r["resume"]["critique"] == 1
    assert "BLOQUANT" in md.read_text() and "[CVE-2026-9999](<https://osv.dev/vulnerability/GHSA-crit-crit-crit>)" in md.read_text()
    # VEX qui déclare les deux non concernées : plus rien de bloquant
    vex = tmp_path / "vex.json"
    vex.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "vulnerabilities": [
        {"id": "CVE-2026-9999", "analysis": {"state": "not_affected", "justification": "code_not_present"},
         "affects": [{"ref": "pkg:npm/lodash@4.17.15"}]},
        {"id": "CVE-2026-0001", "analysis": {"state": "not_affected", "justification": "requires_configuration",
                                             "detail": "TLS assuré par le proxy"},
         "affects": [{"ref": "r1"}]}]}))
    assert outil.main(commun + ["--vex", str(vex), "--markdown", str(md)]) == 0
    assert "non concerné \\(VEX\\) — requires\\_configuration TLS assuré par le proxy" in md.read_text()
    assert outil.main(commun + ["--seuil", "moyenne", "--vex", str(vex)]) == 1
    assert outil.main(commun + ["--seuil", "aucun"]) == 0
    # sans base locale et sans réseau : erreur (code 2), jamais un faux « OK »
    assert outil.main([str(sb), "--hors-ligne"]) == 2
    nv = tmp_path / "x.json"
    nv.write_text("{}")
    assert outil.main([str(nv)]) == 2
    assert outil.main(commun + ["--vex", str(nv)]) == 2
    assert "bloquants" in capsys.readouterr().out


def test_outil_jamais_de_faux_ok(tmp_path):
    """Revue A2-1/A2-2 : SBOM vide, système non couvert, VEX sans cible, Debian absente de la base, export OSV d'un
    autre écosystème -> code 2 ; faille non évaluée avec correctif publié -> bloquante (sauf --inconnue ignore)."""
    outil = _outil()
    deb = ecrire_base(tmp_path / "json.gz")
    z = tmp_path / "all.zip"
    with zipfile.ZipFile(z, "w") as f:
        for x in (FICHE, RUST, CRIT):
            f.writestr(f"{x['id']}.json", json.dumps(x))
    hl = ["--hors-ligne", "--debian-base", str(deb), "--osv-export", str(z)]

    def sbom(comp, nom="s.json"):
        f = tmp_path / nom
        f.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": comp}))
        return str(f)

    assert outil.main([sbom([]), *hl]) == 2                                          # aucun paquet
    rpm = [{"type": "library", "purl": "pkg:rpm/redhat/openssl@3.0.7-1.el9"},
           {"type": "library", "purl": "pkg:cargo/time@0.3.36"}]
    assert outil.main([sbom(rpm), *hl]) == 2                                         # rpm non comparé
    assert outil.main([sbom(bom()), *hl, "--release", "forky"]) == 2                 # forky absente de la base
    seul_npm = tmp_path / "npm.zip"
    with zipfile.ZipFile(seul_npm, "w") as f:
        f.writestr("x.json", json.dumps(CRIT))
    cargo = [{"type": "library", "purl": "pkg:cargo/time@0.3.36"}]
    assert outil.main([sbom(cargo), "--hors-ligne", "--osv-export", str(seul_npm)]) == 2   # crates.io non couvert
    # sévérité non évaluée + correctif publié
    inc = {"openssl": {"CVE-2026-0100": {"releases": {"trixie": {"status": "resolved", "fixed_version": "3.5.4-1",
                                                                   "urgency": "not yet assigned"}}}}}
    b2 = tmp_path / "inc.json"
    b2.write_text(json.dumps(inc))
    ssl = [{"type": "library", "bom-ref": "r1",
            "purl": "pkg:deb/debian/libssl3t64@3.5.1-1?distro=debian-13.8&upstream=openssl%403.5.1-1"}]
    assert outil.main([sbom(ssl), "--hors-ligne", "--debian-base", str(b2)]) == 1
    assert outil.main([sbom(ssl), "--hors-ligne", "--debian-base", str(b2), "--inconnue", "ignore"]) == 0
    vex = tmp_path / "v.json"
    vex.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "vulnerabilities": [
        {"id": "CVE-2026-0100", "analysis": {"state": "not_affected", "justification": "code_not_present"},
         "affects": [{"ref": "urn:cdx:x/1#absent"}]}]}))
    assert outil.main([sbom(ssl), "--hors-ligne", "--debian-base", str(b2), "--vex", str(vex)]) == 2
    vex.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "vulnerabilities": [
        {"id": "CVE-2026-0100", "analysis": {"state": "not_affected", "justification": "code_not_present"},
         "affects": [{"ref": "urn:cdx:x/1#r1"}]}]}))
    assert outil.main([sbom(ssl), "--hors-ligne", "--debian-base", str(b2), "--vex", str(vex)]) == 0
    assert outil.main([sbom(ssl), "--hors-ligne", "--debian-base", str(b2), "--debian-url",
                       "http://127.0.0.1/x"]) == 2                                   # https seulement


@pytest.mark.parametrize("fiche,classement", [
    ({"status": "open", "urgency": "not yet assigned", "nodsa": "Minor issue", "nodsa_reason": ""}, "nodsa"),
    ({"status": "open", "urgency": "unimportant"}, "sans_importance"),
    ({"status": "open", "urgency": "not yet assigned"}, ""),                                   # non classée
    ({"status": "undetermined", "urgency": "not yet assigned", "nodsa": "Minor issue"}, ""),   # indéterminée
    ({"status": "undetermined", "urgency": "unimportant"}, ""),
    ({"status": "open", "urgency": "not yet assigned", "nodsa": ""}, ""),                      # donnée vide
    ({"status": "open", "urgency": "not yet assigned", "nodsa": True}, ""),                    # donnée illisible
    ({"status": "open", "urgency": "end-of-life", "nodsa": "Not supported"}, ""),              # fin de support
    ({"status": "resolved", "fixed_version": "3.5.4-1", "urgency": "not yet assigned", "nodsa": "Minor issue"}, ""),
    ({"status": "resolved", "fixed_version": "3.5.4-1", "urgency": "unimportant"}, ""),        # correctif non repris
])
def test_outil_classement_debian(tmp_path, monkeypatch, capsys, fiche, classement):
    """Décision du 2026-12-29 : au seuil, sans correctif, « nodsa » ou « unimportant » pour cette version de Debian
    -> listée et comptée à part, sans bloquer ; tout le reste bloque comme avant."""
    outil = _outil()
    base = tmp_path / "b.json"
    base.write_text(json.dumps({"openssl": {"CVE-2026-0200": {"releases": {
        "trixie": fiche, "bookworm": {"status": "open", "urgency": "unimportant", "nodsa": "Minor issue"}}}}}))
    sb = tmp_path / "s.json"
    sb.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [
        {"type": "library", "purl": "pkg:deb/debian/libssl3t64@3.5.1-1?distro=debian-13.8&upstream=openssl%403.5.1-1"}]}))

    def analyser(*a, _vrai=cve.analyser_debian):
        return [{**c, "severite": "critique", "score": 9.8} for c in _vrai(*a)]     # score CVSS venu d'OSV
    monkeypatch.setattr(cve, "analyser_debian", analyser)
    js, md = tmp_path / "r.json", tmp_path / "r.md"
    code = outil.main([str(sb), "--hors-ligne", "--debian-base", str(base), "--json", str(js), "--markdown", str(md)])
    r = json.loads(js.read_text())
    assert code == (0 if classement else 1) and r["bloquants"] == (0 if classement else 1)
    assert r["non_bloquants_debian"] == {"nodsa": int(classement == "nodsa"),
                                         "sans_importance": int(classement == "sans_importance")}
    assert [c["id"] for c in r["constats"]] == ["CVE-2026-0200"] and r["resume"]["critique"] == 1    # toujours listée
    assert r["constats"][0]["classement_debian"] == classement
    assert ("ne bloque pas" in md.read_text()) is bool(classement)
    assert ("classés mineurs par Debian, non bloquants : 1" in capsys.readouterr().out) is bool(classement)


def test_markdown_neutralise():
    outil = _outil()
    c = {"id": "CVE-1|x](https://piege)", "lien": "https://osv.dev/vulnerability/X", "paquet": "a|b\nc",
         "ecosysteme": "npm", "version": "1", "corrigee": "", "severite": "haute", "score": None,
         "statut": "sans_correctif", "vex": None}
    r = {"sbom": "s", "verifie": "t", "release": "", "seuil": "haute", "inconnue_bloque": True, "erreur": False,
         "bloquants": 1, "sources": [], "erreurs": ["a\n# titre"], "resume": cve.resume([c]), "constats": [c]}
    md = outil._md(r)
    ligne = [x for x in md.splitlines() if x.startswith("| haute")][0]
    assert ligne.count(" | ") == 5 and "](https://piege)" not in md and "\n# titre" not in md


# ---------------------------------------------------------------------- revue sécurité (3 angles), régressions
def test_fiche_empoisonnee_normalisee(tmp_path):
    """A1-1 : types inattendus dans une fiche OSV (int, chaîne géante, chiffres non ASCII) : jamais d'exception."""
    f = {"id": "GHSA-poison", "aliases": ["CVE-2026-7\nFAUX", 5], "summary": 7, "affected": [
        {"package": "texte"}, 5,
        {"package": {"name": "time", "ecosystem": "crates.io"}, "versions": 5,
         "ranges": [{"type": "SEMVER", "events": 5}, {"type": "SEMVER", "events": [
             {"introduced": 0}, {"fixed": "9" * 5000}, {"introduced": "1.²"}, {"fixed": "0.2.0", "x": 1}]}]}]}
    r = cve.reduire_fiche(f)
    assert r["aliases"] == [] and r["summary"] == "7"
    assert r["affected"][0]["ranges"][0]["events"] == [{"introduced": "0"}, {"fixed": "9" * 100}, {"introduced": "1.²"}]
    c = cve.analyser_osv_local([cve.paquet("crates.io", "time", "0.1.0")], [f])
    assert [x["id"] for x in c] == ["GHSA-poison"] and "\n" not in json.dumps(c)
    assert cve.comparer_debian("²:1", "1") == 0 and cve.comparer_generique("1.²", "1.0") >= -1
    assert cve.comparer_pypi(5, "5") == 0
    z = tmp_path / "crc.zip"
    with zipfile.ZipFile(z, "w") as zf:
        zf.writestr("a.json", json.dumps(CRIT))
    brut = bytearray(z.read_bytes())
    i = brut.find(b'{"id"')
    brut[i + 2] ^= 0xFF                        # contenu modifié : CRC faux
    z.write_bytes(bytes(brut))
    with pytest.raises(cve.ErreurCve):
        cve.lire_export_osv(z)
    profond = tmp_path / "p.json"
    profond.write_text("[" * 100000 + "]" * 100000)
    with pytest.raises(cve.ErreurCve):
        cve.lire_export_osv(profond)


def test_base_debian_abimee(tmp_path):
    """A2-3/A3-4 : gzip coupé, imbrication excessive, version Debian absente -> ErreurCve (jamais 0 constat muet)."""
    ok = ecrire_base(tmp_path / "ok.gz")
    coupe = tmp_path / "coupe.gz"
    coupe.write_bytes(ok.read_bytes()[:-40])
    with pytest.raises(cve.ErreurCve):
        cve.verifier_base_debian(coupe)
    prof = tmp_path / "prof.json"
    prof.write_text('{"openssl": ' + "{\"a\": " * 50000 + "1" + "}" * 50000 + "}")
    with pytest.raises(cve.ErreurCve):
        cve.analyser_debian([cve.paquet("debian", "libssl3t64", "1", "openssl", "1")], prof, "trixie")
    with pytest.raises(cve.ErreurCve) as e:
        cve.analyser_debian([cve.paquet("debian", "libssl3t64", "3.5.1-1", "openssl", "3.5.1-1")], ok, "forky")
    assert e.value.cle == "securite.release_absente"


def test_identifiants_debian_filtres(tmp_path):
    """A1-2/A3-3 : clé CVE avec saut de ligne ignorée ; textes nettoyés."""
    b = {"openssl": {"CVE-2099-1\nFAUX: x": {"releases": {"trixie": {"status": "open", "urgency": "high"}}},
                     "CVE-2099-2": {"description": "a\nb\x1bc", "releases": {"trixie": {
                         "status": "open", "urgency": "high\n", "nodsa": "x\ny"}}}}}
    f = tmp_path / "b.json"
    f.write_text(json.dumps(b))
    c = cve.analyser_debian([cve.paquet("debian", "libssl3t64", "3.5.1-1", "openssl", "3.5.1-1")], f, "trixie")
    assert [x["id"] for x in c] == ["CVE-2099-2"] and c[0]["titre"] == "a b c" and c[0]["severite"] == "haute"
    assert "\n" not in json.dumps(c)


def test_flux_lineaire_gros_paquet(tmp_path):
    """A1-5/A2 : un paquet de 24 Mio est lu en doublant le tampon (pas de relecture quadratique)."""
    b = {"aaa": {"CVE-1": {"description": "x" * (24 << 20), "releases": {}}}, "openssl": BASE["openssl"]}
    f = tmp_path / "g.json"
    f.write_text(json.dumps(b))
    t = time.monotonic()
    c = cve.analyser_debian([cve.paquet("debian", "libssl3t64", "3.5.1-1", "openssl", "3.5.1-1")], f, "trixie")
    assert c and time.monotonic() - t < 5


@pytest.mark.parametrize("url", ["http://security-tracker.debian.org/x", "https://127.0.0.1/x", "https://[::1]/x",
                                 "https://169.254.169.254/latest", "https://localhost/x", "https://a.lan/x?token=1",
                                 "https://u:p@a.lan/x", "ftp://a.lan/x", "https://a.lan/x#f", "https://a .lan/"])
def test_url_refusee(url):
    """A1-4 : https seulement, sans identifiants ni paramètres, jamais une adresse locale."""
    with pytest.raises(cve.ErreurCve) as e:
        cve.valider_url(url, "u", resoudre=False)
    assert e.value.cle == "securite.url"


def test_url_resolue_locale(monkeypatch):
    import socket as so
    monkeypatch.setattr(so, "getaddrinfo", lambda *a, **k: [(so.AF_INET, so.SOCK_STREAM, 6, "", ("127.0.0.1", 443))])
    with pytest.raises(cve.ErreurCve):
        cve.valider_url("https://miroir.lan/json", "u")
    monkeypatch.setattr(so, "getaddrinfo", lambda *a, **k: [(so.AF_INET, so.SOCK_STREAM, 6, "", ("10.1.2.3", 443))])
    assert cve.valider_url("https://miroir.lan/json", "u") == "https://miroir.lan/json"


class _Rep:
    def __init__(self, corps, entetes):
        self.b, self.headers = io.BytesIO(corps), entetes

    def read(self, n=-1):
        return self.b.read(n)

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def test_telechargement_verifie_avant_remplacement(tmp_path, monkeypatch):
    """A2-3/A3-4 : réponse coupée, base illisible ou Content-Length faux : la base précédente reste."""
    dest = ecrire_base(tmp_path / "debian.json.gz")
    avant = dest.read_bytes()
    bon = gzip.compress(json.dumps(BASE).encode())
    cas = [(bon[:-30], {"Content-Encoding": "gzip"}),                                   # gzip coupé
           (bon, {"Content-Encoding": "gzip", "Content-Length": str(len(bon) + 10)}),   # longueur annoncée fausse
           (b"[1, 2]", {}),                                                             # pas la base du tracker
           (("[" * 100000).encode(), {})]
    for corps, ent in cas:
        monkeypatch.setattr(cve, "_ouvrir", lambda req, d, c=corps, e=ent: _Rep(c, e))
        with pytest.raises(cve.ErreurCve):
            cve.Client().telecharger("https://a.lan/json", dest)
        assert dest.read_bytes() == avant
    assert not list(tmp_path.glob("*.part"))
    monkeypatch.setattr(cve, "_ouvrir", lambda req, d: _Rep(json.dumps(BASE).encode(), {"Last-Modified": "Sun\n"}))
    r = cve.Client().telecharger("https://a.lan/json", dest)
    assert r["date"] == "Sun " and cve.verifier_base_debian(dest)["paquets"] == len(BASE)


def test_user_agent_neutre(monkeypatch):
    vu = {}

    def ouvrir(req, d):
        vu.update(dict(req.header_items()))
        return _Rep(b'{"results": []}', {})
    monkeypatch.setattr(cve, "_ouvrir", ouvrir)
    cve.Client().json("https://a.lan/v1/querybatch", {"queries": []})
    assert vu["User-agent"] == "ksocle"


def test_osv_doublons_bornes():
    """A3-5 : les mêmes identifiants répétés par un miroir ne sont comptés qu'une fois."""
    class Repete(FauxClient):
        def json(self, url, corps=None, maximum=0):
            if corps is not None:
                return {"results": [{"vulns": [{"id": "GHSA-crit-crit-crit"}] * 4000} for _ in corps["queries"]]}
            return super().json(url, corps, maximum)
    c, _ = cve.analyser_osv([cve.paquet("npm", "lodash", "4.17.15")], Repete([CRIT]), "https://a.lan")
    assert len(c) == 1


def test_scores_debian_par_osv():
    """A2-1 : la sévérité d'une CVE Debian « non évaluée » vient du CVSS publié par OSV (écosystème Debian:13)."""
    constats = [{"id": "CVE-2026-0003", "origine": "debian", "severite": "inconnue", "score": None}]
    fiche = {"id": "DEBIAN-CVE-2026-0003", "modified": "m", "aliases": ["CVE-2026-0003"],
             "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
             "affected": [{"package": {"name": "openssl", "ecosystem": "Debian:13"},
                           "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}]}]}
    faux = FauxClient([fiche])
    cve.scores_debian(constats, [cve.paquet("debian", "libssl3t64", "3.5.1-1", "openssl", "3.5.1-1")], faux,
                      "https://a.lan", "trixie")
    assert constats[0]["severite"] == "critique" and constats[0]["score"] == 9.8
    assert faux.envois == [{"queries": [{"package": {"ecosystem": "Debian:13", "name": "openssl"},
                                         "version": "3.5.1-1"}]}]


def test_bloquants_inconnue():
    c = [{"severite": "inconnue", "statut": "correctif_publie"}, {"severite": "inconnue", "statut": "sans_correctif"}]
    assert len(cve.bloquants(c, "haute")) == 1 and cve.bloquants(c, "haute", inconnue=False) == []
    h = [{"severite": "haute", "statut": "sans_correctif"}, {"severite": "haute", "statut": "correctif_publie"}]
    assert len(cve.bloquants(h, "haute")) == 2 and len(cve.bloquants(h, "haute", sans_correctif=False)) == 1


# Scores du calculateur de référence FIRST / Red Hat (cvss40.js), relevés le 2026-12-28
REF_CVSS4 = [
    ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N/E:X/CR:X/IR:X/AR:X/MAV:X/MAC:X/MAT:X/MPR:X/"
     "MUI:X/MVC:X/MVI:X/MVA:X/MSC:X/MSI:X/MSA:X/S:X/AU:X/R:X/V:X/RE:X/U:X", 8.7),
    ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 9.3),
    ("CVSS:4.0/AV:L/AC:H/AT:P/PR:L/UI:A/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N", 1.0),
    ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/E:U", 9.1),
    ("CVSS:4.0/AV:P/AC:H/AT:P/PR:H/UI:A/VC:N/VI:N/VA:L/SC:N/SI:N/SA:N", 1.0),
    ("CVSS:4.0/AV:A/AC:L/AT:N/PR:L/UI:P/VC:H/VI:L/VA:N/SC:L/SI:H/SA:N/MSI:S", 8.2),
    ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N", 0.0),
]


@pytest.mark.parametrize("vecteur,attendu", REF_CVSS4)
def test_cvss4_reference(vecteur, attendu):
    from ksocle import cvss4
    assert cvss4.score(vecteur) == attendu


@pytest.mark.parametrize("v", ["CVSS:4.0/AV:N", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "",
                               "CVSS:4.0/AV:Z/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
                               "CVSS:4.0/AV:N/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"])
def test_cvss4_invalide(v):
    from ksocle import cvss4
    assert cvss4.score(v) is None


def test_severite_cvss4_seul():
    """A3-2 : une fiche avec CVSS v4 seulement n'est plus « non évaluée »."""
    f = {"id": "RUSTSEC-2026-0001", "severity": [{"type": "CVSS_V4", "score": REF_CVSS4[1][0]}]}
    assert cve.severite_osv(f) == ("critique", 9.3)
