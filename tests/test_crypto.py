import pytest
from cryptography.fernet import Fernet, InvalidToken
from django.core.exceptions import ImproperlyConfigured

from foundation import crypto
from foundation import settings as foundation
from foundation.mfa import crypto as mfa_crypto
from tests.test_security import _Env

OLD, NEW = Fernet.generate_key().decode(), Fernet.generate_key().decode()


def test_a_secret_is_unreadable_without_its_key():
    token = crypto.encrypt("s3cret-é", [OLD])

    assert "s3cret" not in token
    assert crypto.decrypt(token, [OLD]) == "s3cret-é"
    with pytest.raises(InvalidToken):
        crypto.decrypt(token, [NEW])


def test_keys_rotate_with_the_new_one_first():
    before = crypto.encrypt("old", [OLD])
    after = crypto.encrypt("new", [NEW, OLD])

    assert crypto.decrypt(before, [NEW, OLD]) == "old"
    assert crypto.decrypt(after, [NEW]) == "new"
    with pytest.raises(InvalidToken):
        crypto.decrypt(after, [OLD])


def test_two_factor_secrets_stored_before_this_module_still_decrypt(settings):
    settings.MFA_ENCRYPTION_KEYS = [OLD]
    stored = Fernet(OLD).encrypt(b"totp-secret").decode()

    assert mfa_crypto.decrypt(stored) == "totp-secret"


def test_keys_are_read_from_the_named_variable():
    env = _Env(APP_KEY=f" {NEW}, {OLD} ,")

    assert foundation.encryption_keys(env, "APP_KEY") == [NEW, OLD]


@pytest.mark.parametrize("values", [{}, {"APP_KEY": " , "}, {"APP_KEY": f"{NEW},not-a-key"}])
def test_a_missing_or_bad_key_names_the_variable_and_not_its_value(values):
    with pytest.raises(ImproperlyConfigured, match="APP_KEY") as error:
        foundation.encryption_keys(_Env(**values), "APP_KEY")

    assert "not-a-key" not in str(error.value)
    assert NEW not in str(error.value)
