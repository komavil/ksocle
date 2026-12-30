# SPDX-License-Identifier: AGPL-3.0-or-later
"""Palette des schémas Ports (ksocle.ports.schema) : palette topologie de la charte commune (sombre et claire),
contraste WCAG AA du texte, 3:1 des traits et icônes sur le fond où ils sont posés, aucune police sous 12 px."""
import re

import pytest

from ksocle.ports import schema


def lum(h):
    c = [int(h[i:i + 2], 16) / 255 for i in (1, 3, 5)]
    c = [x / 12.92 if x <= 0.03928 else ((x + 0.055) / 1.055) ** 2.4 for x in c]
    return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2]


def contraste(a, b):
    x, y = sorted((lum(a), lum(b)), reverse=True)
    return (x + 0.05) / (y + 0.05)


PALETTES = {'clair': schema.CLAIR, 'sombre': schema.SOMBRE}


@pytest.mark.parametrize('nom', PALETTES)
def test_texte_aa_sur_toutes_les_surfaces(nom):
    p = PALETTES[nom]
    for t in ('fg', 'fg2'):
        for s in ('bg', 'bx', 'zone', 'pill', 'ibg'):
            assert contraste(p[t], p[s]) >= 4.5, (nom, t, s)
    # accent bleu : texte du bouton Copier et des flèches du tableau (sur la toile), et texte du bouton survolé
    assert contraste(p['tcp'], p['bg']) >= 4.5 and contraste(p['bg'], p['tcp']) >= 4.5


@pytest.mark.parametrize('nom', PALETTES)
def test_traits_et_icones_3_pour_1(nom):
    p = PALETTES[nom]
    for c in ('tcp', 'udp', 'autre'):
        for s in ('bg', 'zone', 'pill', 'bx'):
            assert contraste(p[c], p[s]) >= 3, (nom, c, s)
    for f in ('app', 'cli', 'inf', 'ext', 'sto'):
        assert contraste(p['i-' + f], p['ibg']) >= 3, (nom, f)
    assert contraste(p['zbd'], p['bg']) >= 3


def test_sombre_reprend_la_palette_topologie():
    s = schema.SOMBRE
    assert (s['bg'], s['bx'], s['bd'], s['fg'], s['tcp']) == ('#17242b', '#21333b', '#485764', '#e9ecef', '#4aaed9')
    assert s['udp'] == '#ff8c11' and s['i-sto'] == '#db4081' and s['i-inf'] == '#62a420'


def test_polices_au_moins_12_px():
    css = schema.css_ui()
    tailles = [float(t) for t in re.findall(r'font-size:([0-9.]+)px', css)]
    assert tailles and min(tailles) >= 12
    assert min(schema.F_TITRE, schema.F_TEXTE, schema.F_PILL) >= 12
