"""Identité d'une credential : masque 4 + 4 pour l'affichage, empreinte salée pour corréler.

L'empreinte est calculée sur la valeur COMPLÈTE, au moment où elle est lue (réponse de la
source, scénario du simulateur), AVANT le masquage. Ensuite seuls le masque et l'empreinte
existent. Un masque seul ne corrèle jamais : `AKIA••••MPLE` ne garde que 4 caractères
discriminants, deux clés différentes peuvent le partager.
"""

import hashlib
import hmac

import pytest
from hypothesis import given
from hypothesis import strategies as st

from clearsoc_shared.fingerprint import (
    FINGERPRINT_PATTERN,
    credential_fingerprint,
    protect_credential,
)
from clearsoc_shared.ocsf import OcsfValidationError, parse_ocsf

SALT = "a" * 64
KEY = "AKIAIOSFODNN7EXAMPLE"
SAME_MASK = "AKIAZZZZZZZZZZZZMPLE"  # autre clé, même masque


def _reference(salt: str, value: str) -> str:
    """Recalculée ici avec `hmac`, sans réutiliser le code testé (ni la fonction SQL 0010)."""
    return "hmac-sha256:" + hmac.new(salt.encode(), value.encode(), hashlib.sha256).hexdigest()


def test_the_fingerprint_is_a_salted_hmac_of_the_full_value() -> None:
    assert credential_fingerprint(SALT, KEY) == _reference(SALT, KEY)
    assert FINGERPRINT_PATTERN.fullmatch(credential_fingerprint(SALT, KEY))


def test_surrounding_spaces_are_ignored_like_the_sql_function() -> None:
    # `incident_has_credential` (0010) fait un btrim avant le HMAC.
    assert credential_fingerprint(SALT, f"  {KEY}\n") == credential_fingerprint(SALT, KEY)


def test_protect_gives_the_mask_and_the_fingerprint_never_the_value() -> None:
    identity = protect_credential(KEY, SALT)
    assert identity.masked == "AKIA••••MPLE"
    assert identity.fingerprint == _reference(SALT, KEY)
    assert KEY not in repr(identity)
    assert KEY[4:-4] not in repr(identity)


def test_two_keys_with_the_same_mask_have_different_fingerprints() -> None:
    a, b = protect_credential(KEY, SALT), protect_credential(SAME_MASK, SALT)
    assert a.masked == b.masked
    assert a.fingerprint != b.fingerprint


def test_the_same_key_in_two_organizations_has_two_unrelated_fingerprints() -> None:
    assert (
        protect_credential(KEY, "a" * 64).fingerprint
        != protect_credential(KEY, "b" * 64).fingerprint
    )


@pytest.mark.parametrize(
    "value",
    [
        "AKIA••••MPLE",  # déjà masqué (forme ClearSOC)
        "AKIA************MPLE",  # masqué par la source
        "AKIA...MPLE",
        "abc",  # trop court pour identifier quoi que ce soit
        "",
        "   ",
    ],
)
def test_a_value_that_is_not_complete_gets_a_mask_but_no_fingerprint(value: str) -> None:
    identity = protect_credential(value, SALT)
    assert identity.fingerprint is None


def test_without_a_salt_there_is_no_fingerprint() -> None:
    assert protect_credential(KEY, None).fingerprint is None
    assert protect_credential(KEY, "").fingerprint is None


@given(st.text(min_size=8, max_size=200))
def test_the_mask_never_shows_more_than_eight_characters(value: str) -> None:
    masked = protect_credential(value, SALT).masked
    assert len(masked.replace("••••", "")) <= 8


@pytest.mark.parametrize(
    "where",
    [{"finding": {"credential_fingerprint": "x"}}, {"actor": {"credential_fingerprint": "x"}}],
)
def test_ocsf_refuses_anything_but_a_fingerprint(where: dict[str, object]) -> None:
    base = {
        "class_uid": 2004,
        "category_uid": 2,
        "activity_id": 1,
        "severity_id": 4,
        "time": "2026-11-21T02:14:09Z",
        "message": "m",
        "metadata": {"service": "github"},
    }
    with pytest.raises(OcsfValidationError):
        parse_ocsf({**base, **where})
    good = credential_fingerprint(SALT, KEY)
    key = next(iter(where))
    parsed = parse_ocsf({**base, key: {"credential_fingerprint": good}})
    assert parsed.to_json_dict()[key]["credential_fingerprint"] == good
