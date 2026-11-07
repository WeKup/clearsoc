"""Chiffrement des credentials : objet versionné, rotation de clé, erreurs muettes."""

import pytest
from cryptography.fernet import Fernet

from clearsoc_shared.crypto import CredentialCipher, CredentialsError

SECRET = "whsec_" + "Z" * 43


def _key() -> str:
    return Fernet.generate_key().decode()


def test_round_trip_in_a_versioned_object() -> None:
    cipher = CredentialCipher.from_keys([_key()])
    token = cipher.encrypt_credentials({"hmac_secret": SECRET})
    assert SECRET.encode() not in token
    assert cipher.decrypt_credentials(token) == {"v": 1, "read": {"hmac_secret": SECRET}}
    assert cipher.read_credentials(token) == {"hmac_secret": SECRET}


def test_key_rotation_keeps_old_tokens_readable_then_reencrypts() -> None:
    old, new = _key(), _key()
    before = CredentialCipher.from_setting(old)
    token = before.encrypt_credentials({"hmac_secret": SECRET})

    during = CredentialCipher.from_setting(f"{new},{old}")
    assert during.read_credentials(token) == {"hmac_secret": SECRET}
    rotated = during.rotate(token)

    after = CredentialCipher.from_setting(new)
    assert after.read_credentials(rotated) == {"hmac_secret": SECRET}
    with pytest.raises(CredentialsError):
        after.read_credentials(token)


def test_errors_never_contain_key_or_plaintext() -> None:
    cipher = CredentialCipher.from_keys([_key()])
    token = cipher.encrypt_credentials({"hmac_secret": SECRET})
    other = CredentialCipher.from_keys([_key()])
    with pytest.raises(CredentialsError) as excinfo:
        other.read_credentials(token)
    assert SECRET not in str(excinfo.value)
    assert token.decode() not in str(excinfo.value)


@pytest.mark.parametrize("setting", ["", " , ", "not-a-fernet-key"])
def test_invalid_keys_are_refused(setting: str) -> None:
    with pytest.raises(CredentialsError) as excinfo:
        CredentialCipher.from_setting(setting)
    assert "not-a-fernet-key" not in str(excinfo.value)


def test_unversioned_document_is_refused() -> None:
    key = _key()
    raw = Fernet(key.encode()).encrypt(b'{"hmac_secret": "x"}')
    with pytest.raises(CredentialsError):
        CredentialCipher.from_keys([key]).decrypt_credentials(raw)
