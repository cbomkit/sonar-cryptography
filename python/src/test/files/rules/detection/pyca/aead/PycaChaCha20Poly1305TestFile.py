import os

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

data = b"a secret message"
aad = b"authenticated but unencrypted data"
key = ChaCha20Poly1305.generate_key()  # Noncompliant {{(SecretKey) ChaCha20}}
chacha = (
    ChaCha20Poly1305(  # Noncompliant {{(AuthenticatedEncryption) ChaCha20-Poly1305}}
        key
    )
)
nonce = os.urandom(12)
ct = chacha.encrypt(nonce, data, aad)
nonce2 = os.urandom(12)
chacha.decrypt(nonce2, ct, aad)


class Box:
    def __init__(self, key):
        self._aead = ChaCha20Poly1305(  # Noncompliant {{(AuthenticatedEncryption) ChaCha20-Poly1305}}
            key
        )

    def seal(self, nonce, data):
        return self._aead.encrypt(nonce, data, None)
