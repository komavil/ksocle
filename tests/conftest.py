# SPDX-License-Identifier: AGPL-3.0-or-later
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
# ksocle-maj (paquet séparé, image à part) : importable par chaque fichier de test, même lancé seul
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "ksocle-maj"))
