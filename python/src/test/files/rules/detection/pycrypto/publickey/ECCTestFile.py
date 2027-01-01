from Crypto.PublicKey import ECC


def test_ecc():
    key1 = ECC.generate(curve="Ed25519")  # Noncompliant {{(PrivateKey) Ed25519}}
    key2 = ECC.construct(  # Noncompliant {{(Key) x448}}
        curve="Curve448", seed=b"A" * 56
    )
    key3 = ECC.import_key("abcdef")  # Noncompliant {{(Key) EC}}


def concatenated(override):
    prefix = "Ed"
    ECC.generate(prefix + "25519")  # Noncompliant {{(PrivateKey) Ed25519}}
    prefix = override
    ECC.generate(prefix + "25519")
