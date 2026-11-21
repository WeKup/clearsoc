"""Masquage avant envoi à un LLM et réinjection (garde-fou 5 de la spec, futur fournisseur)."""

import pytest

from clearsoc_agents.llm.masking import Masker, UnknownTokenError
from clearsoc_shared.redact import find_secrets

KEY = "AKIAIOSFODNN7EXAMPLE"


def test_ips_emails_and_keys_become_stable_tokens() -> None:
    masker = Masker()
    masked = masker.mask(
        f"deploy-bot ({KEY}) depuis 198.51.100.23 puis 198.51.100.23, "
        "alerte à m.leroy@acme.example, IPv6 2001:db8::7"
    )
    assert masked == ("deploy-bot (KEY_1) depuis IP_1 puis IP_1, alerte à EMAIL_1, IPv6 IP_2")


def test_the_answer_gets_the_values_back_but_never_the_secret() -> None:
    masker = Masker()
    masker.mask(f"{KEY} utilisée depuis 198.51.100.23 par m.leroy@acme.example")
    answer = masker.unmask("Désactivez KEY_1, bloquez IP_1 et prévenez EMAIL_1.")
    assert answer == (
        "Désactivez AKIA••••MPLE, bloquez 198.51.100.23 et prévenez m.leroy@acme.example."
    )
    assert KEY not in answer
    assert find_secrets(answer) == []


def test_an_invented_token_invalidates_the_answer() -> None:
    masker = Masker()
    masker.mask("depuis 198.51.100.23")
    with pytest.raises(UnknownTokenError):
        masker.unmask("Bloquez IP_1 et KEY_9.")


def test_structures_are_masked_keys_included() -> None:
    masker = Masker()
    data = masker.mask_data({"ip": "203.0.113.42", "198.51.100.1": [KEY, 3, None]})
    assert data == {"ip": "IP_1", "IP_2": ["KEY_1", 3, None]}


def test_version_numbers_are_not_taken_for_ips() -> None:
    assert Masker().mask("sharp 0.32.5 et openssh 9.2p1") == "sharp 0.32.5 et openssh 9.2p1"
