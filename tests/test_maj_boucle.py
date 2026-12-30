# SPDX-License-Identifier: AGPL-3.0-or-later
"""La recherche périodique des mises à jour survit à toute réponse de la source."""
import asyncio

import httpx
import pytest

from ksocle.admin import Appli, Socle
from ksocle.admin import maj as module


def socle(tmp_path, reponse):
    s = Socle(Appli('essai', '1.0.0', tmp_path, tmp_path / 'e.db'))
    s.maj.poser_source({'type': 'github', 'depot': 'exemple/essai'})
    s.maj.transport = httpx.MockTransport(lambda r: httpx.Response(200, json=reponse))
    return s


@pytest.mark.parametrize('reponse', [{'tag_name': 'v2.0.0', 'body': 5}, {'tag_name': 'v2.0.0', 'assets': 5}, [1], 5, None])
def test_reponse_mal_typee(tmp_path, reponse):
    r = asyncio.run(socle(tmp_path, reponse).maj.verifier())
    assert r['erreur']


def test_boucle_continue_apres_une_erreur(tmp_path, monkeypatch):
    m = socle(tmp_path, {}).maj
    tours = []

    def source():
        tours.append(1)
        raise RuntimeError('base verrouillée')

    async def dormir(_):
        if len(tours) == 3:
            raise asyncio.CancelledError
    monkeypatch.setattr(m, 'source', source)
    monkeypatch.setattr(module.asyncio, 'sleep', dormir)
    with pytest.raises(asyncio.CancelledError):
        asyncio.run(m.boucle())
    assert len(tours) == 3
