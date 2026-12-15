from Cryptodome.Protocol.KDF import HKDF, PBKDF2
from Cryptodome.Hash import SHA256

def derive(pin, rounds):
    return PBKDF2(str(pin), b'12345678', count=rounds)  # Noncompliant

derive(rounds=100000, pin=482913)

def derive_multiple(rounds, pin):
    return PBKDF2(str(pin), b'12345678', count=rounds)  # Noncompliant

derive_multiple(4000, 123456)
derive_multiple(5000, 987654)

def test(password, salt):
    length = 16
    PBKDF2(password, salt, dkLen=length * 2, count=10**6)  # Noncompliant
    PBKDF2(password, salt, dkLen=0x20, count=1_000_000)  # Noncompliant
    PBKDF2(password, salt, dkLen=268435456, count=10**1000000)  # Noncompliant
    PBKDF2(password, salt, dkLen=-1, count=0)  # Noncompliant
    PBKDF2(password, salt, dkLen=8 // 0, count=3_000_000_000)  # Noncompliant
    a, b = HKDF(password, (256 // 8), salt, SHA256, num_keys=2)  # Noncompliant
    HKDF(password, SHA256.digest_size, salt, SHA256)  # Noncompliant

def keyword_only(pin, *, rounds):
    return PBKDF2(str(pin), b'12345678', count=rounds)  # Noncompliant

keyword_only(135790, rounds=1 << 14)
