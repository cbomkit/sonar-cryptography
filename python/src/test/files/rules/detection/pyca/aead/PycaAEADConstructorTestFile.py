import os

from cryptography.hazmat.primitives.ciphers.aead import (
    AESCCM,
    AESGCM,
    AESOCB3,
    AESSIV,
    ChaCha20Poly1305,
)


def encrypt_with_random_key(data):
    key = os.urandom(32)
    aesgcm = AESGCM(key)  # Noncompliant {{(AuthenticatedEncryption) AES-GCM}}
    nonce = os.urandom(12)
    return aesgcm.encrypt(nonce, data, None)


class Box:
    def __init__(self, key):
        self._aead = ChaCha20Poly1305(  # Noncompliant {{(AuthenticatedEncryption) ChaCha20-Poly1305}}
            key
        )

    def seal(self, nonce, data):
        return self._aead.encrypt(nonce, data, None)


def reencrypt(old_key, new_key, nonce, data):
    old = AESGCM(old_key)  # Noncompliant {{(AuthenticatedEncryption) AES-GCM}}
    new = AESGCM(new_key)  # Noncompliant {{(AuthenticatedEncryption) AES-GCM}}
    return new.encrypt(nonce, old.decrypt(nonce, data, None), None)


def other_modes(key, nonce, data):
    AESOCB3(key).encrypt(nonce, data, None)  # Noncompliant {{(BlockCipher) AES-OCB}}
    AESSIV(key).encrypt(data, None)  # Noncompliant {{(BlockCipher) AES-SIV}}
    AESCCM(key).decrypt(  # Noncompliant {{(AuthenticatedEncryption) AES-CCM}}
        nonce, data, None
    )
