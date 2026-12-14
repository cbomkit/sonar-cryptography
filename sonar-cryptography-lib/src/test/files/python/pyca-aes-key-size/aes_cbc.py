from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


def aes_cbc_examples():
    iv = b"1234567890abcdef"
    key128 = b"0123456789abcdef"
    key192 = b"0123456789abcdef01234567"
    key256 = b"0123456789abcdef0123456789abcdef"

    aes128 = algorithms.AES(key128)
    cipher128 = Cipher(aes128, modes.CBC(iv))
    cipher128.encryptor()

    aes192 = algorithms.AES(key192)
    cipher192 = Cipher(aes192, modes.CBC(iv))
    cipher192.encryptor()

    aes256 = algorithms.AES(key256)
    cipher256 = Cipher(aes256, modes.CBC(iv))
    cipher256.encryptor()
