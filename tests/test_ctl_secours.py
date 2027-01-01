# SPDX-License-Identifier: AGPL-3.0-or-later
"""Commandes de secours sans charger l'appli : base jamais créée ici, version lue dans main.py, code et remise à zéro servis."""
import os
import re

import pytest

from ksocle.admin.ctl import secours


@pytest.fixture
def app(tmp_path, monkeypatch):
    (tmp_path / "main.py").write_text('VERSION = "0.0.1-alpha"\nraise SystemExit("appli importée")\n')
    monkeypatch.setenv("ESSAI_DONNEES", str(tmp_path / "d"))
    monkeypatch.setenv("INVOCATION_ID", "x")
    (tmp_path / "d").mkdir()
    return tmp_path


def lancer(app, *a):
    return secours("essai", str(app / "main.py"), argv=list(a))


def test_sans_base_rien_n_est_cree(app, capsys):
    assert lancer(app, "version") == 0 and capsys.readouterr().out == "essai 0.0.1-alpha\n"
    for c in ("enroll-code", "reset-admin", "acces-lire", "coupure-suite"):
        assert lancer(app, c) == 1 and "has not started yet" in capsys.readouterr().err
    assert list((app / "d").iterdir()) == [] and "INVOCATION_ID" not in os.environ


def test_code_puis_remise_a_zero(app, capsys):
    from ksocle.admin.stockage import Stockage
    Stockage(app / "d" / "socle.sqlite").fermer()
    codes = []
    for a in (("enroll-code",), ("enroll-code",), ("enroll-code", "--new"), ("reset-admin",)):
        assert lancer(app, *a) == 0
        codes.append(re.search(r"([0-9A-F]{4}(-[0-9A-F]{4}){3})", capsys.readouterr().out)[1])
    assert codes[0] == codes[1] != codes[2]


def test_reponse_normale_sans_echec_au_journal(app, capsys, monkeypatch):
    """Demandée par le moteur : 0 et la réponse sur la sortie d'erreur ; à la console, le code lui-même."""
    from ksocle.admin.stockage import Stockage

    def vu(*a):
        rc = lancer(app, *a)
        return rc, capsys.readouterr().err.splitlines()[-1]
    monkeypatch.setenv("KSOCLE_REPONSE", "1")
    assert vu("enroll-code") == (0, "ksocle-reponse 1")                    # service jamais démarré
    assert vu("config-destination", "lister") == (0, "ksocle-reponse 69")
    st = Stockage(app / "d" / "socle.sqlite")
    st.ecrire("INSERT INTO socle_comptes(utilisateur, hash, role, cree) VALUES('chef', 'x', 'admin', 1)")
    st.fermer()
    assert vu("enroll-code") == (0, "ksocle-reponse 3")
    monkeypatch.delenv("KSOCLE_REPONSE")
    assert lancer(app, "enroll-code") == 3 and "ksocle-reponse" not in capsys.readouterr().err
