"""Encryption for the 2FA secrets allauth.mfa keeps in the database (TOTP keys, recovery-code
seeds), and for setup state parked in the cache: foundation.crypto with MFA_ENCRYPTION_KEYS."""

from django.conf import settings

from foundation import crypto


def encrypt(text: str) -> str:
    return crypto.encrypt(text, settings.MFA_ENCRYPTION_KEYS)


def decrypt(token: str) -> str:
    return crypto.decrypt(token, settings.MFA_ENCRYPTION_KEYS)
