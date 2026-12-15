from Crypto.Cipher import AES, DES
from Crypto.Hash import SHA256
from Cryptodome.Signature import DSS
from Cryptodome.Random import get_random_bytes as random_bytes

def unrelated(factory, new, key, rng):
    factory.new()
    new()
    rng.choice([1, 2])
    DSS.new(key, 'fips-186-3')

def operations(key, data):
    a = AES.new(mode=AES.MODE_GCM, key=key)  # Noncompliant
    b = DES.new(b'12345678', DES.MODE_ECB)  # Noncompliant
    ciphertext, tag = a.encrypt_and_digest(data)
    b.decrypt(b'12345678')
    hashes = {}
    hashes['digest'] = SHA256.new(data)  # Noncompliant
    c = AES.new(key, AES.MODE_GCM, nonce=a.nonce)  # Noncompliant
    c.decrypt_and_verify(ciphertext, tag)
    AES.new(key, AES.MODE_ECB).encrypt(  # Noncompliant
        AES.new(key, AES.MODE_CBC).decrypt(data)  # Noncompliant
    )
    random_bytes(16)  # Noncompliant
    reused = AES.new(key, AES.MODE_ECB)  # Noncompliant
    reused = DES.new(b'12345678', DES.MODE_ECB)  # Noncompliant
    reused.decrypt(data)
