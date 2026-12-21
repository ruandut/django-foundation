"""Encryption for secrets a project keeps in its database, such as another service's tokens.
Fernet, with keys from foundation.settings.encryption_keys(): the first key encrypts, any of them
decrypts, so keys can be rotated."""

from collections.abc import Iterable
from functools import cache

from cryptography.fernet import Fernet, MultiFernet


@cache
def _fernet(keys: tuple[str, ...]) -> MultiFernet:
    return MultiFernet([Fernet(key) for key in keys])


def encrypt(text: str, keys: Iterable[str]) -> str:
    return _fernet(tuple(keys)).encrypt(text.encode()).decode()


def decrypt(token: str, keys: Iterable[str]) -> str:
    """Raises cryptography.fernet.InvalidToken when none of the keys made the token."""
    return _fernet(tuple(keys)).decrypt(token.encode()).decode()
