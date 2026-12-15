from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

digest = hashes.Hash(hashes.SHA256())
key = AESGCM.generate_key(bit_length=256)
private_key = ec.generate_private_key(ec.SECP384R1())
