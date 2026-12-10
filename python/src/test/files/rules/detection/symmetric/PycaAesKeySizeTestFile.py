from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


def split():
    return b"a", b"b"


def aes_cbc_sizes(key):
    # Exercise other assignment forms in the same scope as the AES constructors.
    iv = b"1234567890abcdef"
    a, b = split()
    d = {}
    d["x"] = len(iv)

    # Each Cipher traces its own assigned algorithm.
    aes128 = algorithms.AES(b"0123456789abcdef")
    cipher128 = Cipher(aes128, modes.CBC(iv))  # Noncompliant {{(BlockCipher) AES-128-CBC}}
    cipher128.encryptor()

    aes192 = algorithms.AES(b"0123456789abcdef01234567")
    cipher192 = Cipher(aes192, modes.CBC(iv))  # Noncompliant {{(BlockCipher) AES-192-CBC}}
    cipher192.encryptor()

    aes256 = algorithms.AES(b"0123456789abcdef0123456789abcdef")
    cipher256 = Cipher(aes256, modes.CBC(iv))  # Noncompliant {{(BlockCipher) AES-256-CBC}}
    cipher256.encryptor()

    # A short literal and a caller-supplied key both leave the size unspecified.
    invalid = Cipher(algorithms.AES(b"short"), modes.CBC(iv))  # Noncompliant {{(BlockCipher) AES-CBC}}
    unknown = Cipher(algorithms.AES(key), modes.CBC(iv))  # Noncompliant {{(BlockCipher) AES-CBC}}


def aes_xts_sizes():
    # A combined XTS key does not identify a single AES key length in this detection.
    tweak = b"1234567890abcdef"
    key256 = b"0123456789abcdef0123456789abcdef"
    key512 = b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

    cipher128 = Cipher(algorithms.AES(key256), modes.XTS(tweak))  # Noncompliant {{(BlockCipher) AES-XTS}}
    cipher256 = Cipher(algorithms.AES(key512), modes.XTS(tweak))  # Noncompliant {{(BlockCipher) AES-XTS}}
