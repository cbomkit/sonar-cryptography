import os

from cryptography.hazmat.primitives.ciphers.aead import (
    AESCCM,
    AESGCM,
    AESGCMSIV,
    AESOCB3,
    AESSIV,
)


def encrypt_with_random_key(data):
    key = os.urandom(32)
    aesgcm = AESGCM(key)  # Noncompliant {{(AuthenticatedEncryption) AES-GCM}}
    nonce = os.urandom(12)
    return aesgcm.encrypt(nonce, data, None)


class Box:
    def __init__(self, key):
        self._aead = AESGCM(key)  # Noncompliant {{(AuthenticatedEncryption) AES-GCM}}

    def seal(self, nonce, data):
        return self._aead.encrypt(nonce, data, None)


def reencrypt(old_key, new_key, nonce, data):
    old = AESGCM(old_key)  # Noncompliant {{(AuthenticatedEncryption) AES-GCM}}
    new = AESGCM(new_key)  # Noncompliant {{(AuthenticatedEncryption) AES-GCM}}
    return new.encrypt(nonce, old.decrypt(nonce, data, None), None)


def other_modes(key, nonce, data):
    AESOCB3(key).encrypt(  # Noncompliant {{(AuthenticatedEncryption) AES-OCB}}
        nonce, data, None
    )
    AESSIV(key).encrypt(  # Noncompliant {{(AuthenticatedEncryption) AES-SIV}}
        data, None
    )
    AESCCM(key).decrypt(  # Noncompliant {{(AuthenticatedEncryption) AES-CCM}}
        nonce, data, None
    )
    AESGCMSIV(key).encrypt(  # Noncompliant {{(AuthenticatedEncryption) AES-GCM-SIV}}
        nonce, data, None
    )


def known_sizes():
    key = AESGCMSIV.generate_key(bit_length=256)  # Noncompliant {{(SecretKey) AES}}
    AESGCMSIV(key=key)  # Noncompliant {{(AuthenticatedEncryption) AES-256-GCM-SIV}}
    AESOCB3(  # Noncompliant {{(AuthenticatedEncryption) AES-192-OCB}}
        AESOCB3.generate_key(192)  # Noncompliant {{(SecretKey) AES}}
    )


def unknown_sizes(flag, args):
    key = AESGCM.generate_key(bit_length=128)  # Noncompliant {{(SecretKey) AES}}
    if flag:
        key = os.urandom(32)
    AESGCM(key)  # Noncompliant {{(AuthenticatedEncryption) AES-GCM}}
    other = AESCCM.generate_key(bit_length=256)  # Noncompliant {{(SecretKey) AES}}
    AESGCM(other)  # Noncompliant {{(AuthenticatedEncryption) AES-GCM}}
    AESGCM(*args)  # Noncompliant {{(AuthenticatedEncryption) AES-GCM}}
