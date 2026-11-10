"""Temps de réponse comparable : e-mail inconnu contre mauvais mot de passe (anti-énumération).

Hors suite par défaut (sensible à la charge de la machine) : `uv run pytest -m timing`.
La garantie déterministe (une vérification argon2id dans les deux cas) est dans
`test_auth.py::test_unknown_user_costs_one_password_verification_too`.
"""

import statistics
import time

import pytest

from api_support import ClientFactory
from auth_support import login, new_email, register

pytestmark = [pytest.mark.docker, pytest.mark.timing]

ROUNDS = 40
WARMUP = 5
# argon2id domine (dizaines de ms) : l'écart des médianes doit rester sous 15 %.
MAX_GAP = 0.15


async def test_unknown_email_and_wrong_password_take_comparable_time(
    make_client: ClientFactory,
) -> None:
    email = new_email()
    setup = await make_client(ip="198.51.100.90")
    assert (await register(setup, email)).status_code == 202
    samples: dict[str, list[float]] = {"inconnu": [], "mauvais mot de passe": []}
    for i in range(WARMUP + ROUNDS):
        # Une IP par tour : le verrouillage ne doit pas fausser la mesure.
        client = await make_client(ip=f"10.9.{i // 250}.{i % 250 + 1}")
        for name, target in (("inconnu", new_email("ghost")), ("mauvais mot de passe", email)):
            start = time.perf_counter()
            response = await login(client, target, f"wrong password {i}")
            elapsed = time.perf_counter() - start
            assert response.status_code in (401, 429)
            if i >= WARMUP:
                samples[name].append(elapsed)
        # L'e-mail réel se verrouille au bout de 5 échecs : on repart d'un compte neuf.
        if i % 4 == 3:
            email = new_email()
            assert (await register(setup, email)).status_code == 202

    medians = {name: statistics.median(v) * 1000 for name, v in samples.items()}
    print(f"\nmédianes : {medians}")  # noqa: T201 - résultat de mesure affiché avec -s
    low, high = sorted(medians.values())
    assert (high - low) / high < MAX_GAP, medians
