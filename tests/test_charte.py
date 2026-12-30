"""Charte commune : aucun texte sous 12 px, contraste WCAG AA des textes sur les surfaces, dans les deux thèmes."""
import re
from pathlib import Path

import ksocle

CSS = (Path(ksocle.chemin_web()) / "charte" / "charte.css").read_text(encoding="utf-8")


def _variables(selecteur):
    m = re.search(re.escape(selecteur) + r"\s*\{([^}]*)\}", CSS)
    assert m, selecteur
    return dict(re.findall(r"(--[\w-]+)\s*:\s*(#[0-9a-fA-F]{6})", m.group(1)))


def _lum(h):
    def c(v):
        v = int(v, 16) / 255
        return v / 12.92 if v <= 0.03928 else ((v + 0.055) / 1.055) ** 2.4
    r, g, b = c(h[1:3]), c(h[3:5]), c(h[5:7])
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def _contraste(a, b):
    la, lb = sorted([_lum(a), _lum(b)], reverse=True)
    return (la + 0.05) / (lb + 0.05)


def test_police_12px_minimum():
    tailles = [float(x) for x in re.findall(r"font-size:\s*([0-9.]+)px", CSS)]
    assert tailles and min(tailles) >= 12


def test_contraste_aa_deux_themes():
    sombre = _variables(":root")
    clair = {**sombre, **_variables(':root[data-theme="clair"]')}
    for nom, v in (("sombre", sombre), ("clair", clair)):
        for texte in ("--text", "--text-2", "--text-3", "--link"):
            for fond in ("--bg", "--surface"):
                r = _contraste(v[texte], v[fond])
                assert r >= 4.5, f"{nom} : {texte} sur {fond} = {r:.2f}"


def test_composants_presents():
    for cls in (".topbar", ".sidenav", ".nav-item", ".card", ".tbl", ".btn-primary", ".btn-danger", ".input",
                ".note-warn", ".dlg", ".toast", ".pill-ok", ".chargement", ".onglets"):
        assert cls in CSS, cls


def test_exemple_reference_les_fichiers():
    page = (Path(ksocle.chemin_web()) / "charte" / "exemple.html").read_text(encoding="utf-8")
    assert "../socle/prefs.js" in page and "charte.css" in page
    assert page.index("prefs.js") < page.index("charte.css")
