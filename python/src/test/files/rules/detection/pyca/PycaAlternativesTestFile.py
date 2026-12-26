import os

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

AESGCM.generate_key(bit_length=None or 256)  # Noncompliant {{(SecretKey) AES}}

AESGCM.generate_key(  # Noncompliant {{(SecretKey) AES}}
    bit_length=os.getenv("BITS") or 256
)

AESGCM.generate_key(  # Noncompliant {{(SecretKey) AES}}
    bit_length=([128, 256] or [192, 256])[1]
)
AESGCM.generate_key(  # Noncompliant {{(SecretKey) AES}}
    bit_length=([128, 256] or [192, 256])[0]
)


def choose(a, b):
    return a or b


ec.generate_private_key(  # Noncompliant {{(PrivateKey) EC-secp256r1}}
    choose(None, ec.SECP256R1())
)
ec.generate_private_key(choose(ec.SECP384R1(), ec.SECP521R1())) # Noncompliant {{(PrivateKey) EC-secp384r1}} {{(PrivateKey) EC-secp521r1}}