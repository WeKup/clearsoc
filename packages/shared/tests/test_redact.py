"""Masquage des secrets (4 premiers et 4 derniers caractères au plus) et types de credentials."""

import pytest

from clearsoc_shared.credentials import GENERIC, credential_kind
from clearsoc_shared.redact import MASK, find_secrets, mask_secret, scrub_secrets

# Faux secrets aux formats publiés par les émetteurs (aucun n'est valide).
SECRETS = {
    "aws": "AKIAIOSFODNN7EXAMPLE",
    "github": "ghp_" + "A1b2C3d4E5" * 4,
    "github-fine-grained": "github_pat_" + "11ABCDEFG0" * 3,
    "npm": "npm_" + "x9Y8z7W6v5U4" * 3,
    "slack": "xoxb-" + "1234567890-abcdefghij",
    "stripe": "sk_live_" + "4eC39HqLyjWDarjtT1zdp7dc",
    "google": "AIza" + "SyD-1234567890abcdefghijklmnopqrstu",
    "clearsoc": "whsec_" + "Zm9vYmFyYmF6cXV4cXV1eHF1dXg",
}


@pytest.mark.parametrize("name", sorted(SECRETS))
def test_known_formats_are_found_and_masked(name: str) -> None:
    secret = SECRETS[name]
    text = f"valeur lue : {secret} (fin)"
    assert find_secrets(text) == [secret]
    scrubbed = scrub_secrets(text)
    assert secret not in scrubbed
    assert find_secrets(scrubbed) == []
    assert mask_secret(secret) in scrubbed


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("AKIAIOSFODNN7EXAMPLE", "AKIA" + MASK + "MPLE"),
        ("abcdefghijk", "abcd" + MASK),
        ("short", MASK),
    ],
)
def test_mask_shows_at_most_four_plus_four(value: str, expected: str) -> None:
    masked = mask_secret(value)
    assert masked == expected
    revealed = masked.replace(MASK, "")
    assert len(revealed) <= 8
    assert len(revealed) <= len(value) // 2 or len(value) >= 16


def test_assignments_hide_the_value_but_keep_the_name() -> None:
    assert scrub_secrets("password=Sup3rS3cret!") == "password=" + MASK
    fake = "abcdefgh" + "12345678"  # assemblé : un faux jeton littéral alerterait gitleaks
    assert scrub_secrets("token: " + fake) == "token: " + MASK
    assert find_secrets("password=" + MASK) == []


def test_ordinary_text_is_left_alone() -> None:
    text = (
        "Commit a3f9c1e7d2b84f6091c5e3a7b2d4f8e1c6a9b0d3 sur acme-corp/api-gateway, CVE-2023-4863"
    )
    assert scrub_secrets(text) == text
    assert find_secrets(text) == []


@pytest.mark.parametrize(
    ("uid", "title", "key", "feminine"),
    [
        ("AKIA" + MASK + "MPLE", None, "aws-access-key", True),
        (None, "Amazon AWS Access Key ID", "aws-access-key", True),
        ("ghp_" + MASK, None, "github-token", False),
        ("npm_" + MASK, None, "npm-token", False),
        (None, "Stripe API Key", "stripe-key", True),
        (None, "RSA private key", "private-key", True),
    ],
)
def test_credential_kind(uid: str | None, title: str | None, key: str, feminine: bool) -> None:
    kind = credential_kind(uid, title)
    assert (kind.key, kind.feminine) == (key, feminine)
    assert "AKIA" + MASK + "MPLE" in kind.revoke("AKIA" + MASK + "MPLE")


def test_unknown_credential_is_a_generic_secret() -> None:
    assert credential_kind(None, "Something unusual") is GENERIC
    assert credential_kind("zz_" + MASK, None) is GENERIC
