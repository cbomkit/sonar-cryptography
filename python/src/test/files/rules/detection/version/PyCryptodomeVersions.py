from Crypto.Cipher import AES, ChaCha20, ChaCha20_Poly1305
from Crypto.Hash import SHA512, BLAKE2b, SHAKE128, TupleHash128, Poly1305
from Crypto.PublicKey import ECC
from Crypto.Signature import DSS, eddsa
from Cryptodome.Hash import cSHAKE256, KMAC128
from Cryptodome.Protocol import DH, KDF


def primitives(key, data, signature, prf):
    digest = SHA512.new(data)
    BLAKE2b.new(data=data)
    ChaCha20.new(key=key)
    SHAKE128.new(data=data)
    signer = DSS.new(ECC.generate(curve="P-256"), "fips-186-3")
    signer.sign(digest)
    SHA512.new(data, truncate="256")
    SHA512.new(data, "224")
    ChaCha20_Poly1305.new(key=key)
    Poly1305.new(key=key, cipher=AES)
    cSHAKE256.new()
    TupleHash128.new()
    KMAC128.new(key=key)
    verifier = eddsa.new(eddsa.import_public_key(key), mode="rfc8032")
    verifier.verify(data, signature)
    KDF.SP800_108_Counter(master=key, key_len=16, prf=prf)


def agreement(private_bytes, public_bytes, kdf):
    private = DH.import_x25519_private_key(private_bytes)
    public = DH.import_x25519_public_key(public_bytes)
    return DH.key_agreement(kdf=kdf, static_priv=private, static_pub=public)
