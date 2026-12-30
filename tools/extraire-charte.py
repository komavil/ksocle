#!/usr/bin/env python3
"""Génère ksocle/web/charte/charte.css depuis la feuille de kyslog (référence de la charte commune).

Garde les variables (thèmes sombre et clair), la base, la disposition (barre du haut, colonne de gauche, contenu),
les composants communs (cartes, tableaux, boutons, champs, onglets, notes, pastilles, fenêtres, toasts, assistant,
connexion, À propos) et les règles @media ; écarte les règles propres à kyslog (gravités, histogramme, journal,
console, filtres). À relancer quand la charte de kyslog évolue :

    python3 tools/extraire-charte.py ../kyslog/site/app/static/styles.css
"""
import re
import sys
from pathlib import Path

ICI = Path(__file__).resolve().parents[1]
SORTIE = ICI / "ksocle" / "web" / "charte" / "charte.css"
PROPRES = re.compile(r"\.(grav|gfond|gfil|legende|histo|infobulle|classement|logs|c-heure|c-hote|c-grav|c-fac|c-app|"
                     r"c-msg|filtres|plage|ligne-periode|console|attente-vide|etat-cnx|recette|releve|ports-ecran|"
                     r"compteur|zone-pem|a-declarer|test-ad|ad-)")
EN_TETE = """/* ==========================================================================
   ksocle — charte graphique commune des applis, thèmes sombre et clair.
   Générée par tools/extraire-charte.py depuis la feuille de kyslog ; ne pas éditer à la main : corriger la
   référence puis relancer. Règles d'usage : docs/charte.md. Thème : data-theme="clair" sur <html> (posé avant le
   rendu par socle/prefs.js), sombre sinon. Texte >= 12 px, contraste >= 4,5:1 (vérifié par les tests).
   ========================================================================== */
"""


def blocs(texte):
    i, n = 0, len(texte)
    while i < n:
        j = texte.find("{", i)
        if j < 0:
            return
        prelude = texte[i:j].strip()
        prof, k = 1, j + 1
        while k < n and prof:
            prof += {"{": 1, "}": -1}.get(texte[k], 0)
            k += 1
        yield prelude, texte[j + 1:k - 1]
        i = k


def garder(prelude):
    sels = [s.strip() for s in prelude.split(",")]
    gardes = [s for s in sels if not PROPRES.search(s)]
    return ", ".join(gardes)


def main():
    src = Path(sys.argv[1] if len(sys.argv) > 1 else ICI.parent / "kyslog/site/app/static/styles.css")
    texte = re.sub(r"/\*.*?\*/", "", src.read_text(encoding="utf-8"), flags=re.S)
    sortie = [EN_TETE]
    for prelude, corps in blocs(texte):
        if prelude.startswith("@keyframes"):
            sortie.append(f"{prelude} {{{corps}}}\n")
        elif prelude.startswith("@media"):
            internes = [(garder(p), c) for p, c in blocs(corps)]
            internes = [f"  {p} {{{c.strip()}}}\n" for p, c in internes if p]
            if internes:
                sortie.append(f"{prelude} {{\n{''.join(internes)}}}\n")
        else:
            p = garder(prelude)
            if p:
                corps = re.sub(r"\s+", " ", corps.strip())
                if p.endswith(".logo"):   # règle de la charte : aucun texte sous 12 px
                    corps = corps.replace("width: 34px", "width: 40px").replace("font-size: 10px", "font-size: 12px")
                sortie.append(f"{p} {{ {corps} }}\n")
    SORTIE.write_text("".join(sortie), encoding="utf-8")
    print(f"{SORTIE.relative_to(ICI)} : {len(sortie) - 1} règles")


if __name__ == "__main__":
    main()
