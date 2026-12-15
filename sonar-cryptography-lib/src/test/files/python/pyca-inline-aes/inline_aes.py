from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


def inline_aes(key):
    iv = b"1234567890abcdef"
    cipher128 = Cipher(algorithms.AES(b"0123456789abcdef"), modes.CBC(iv))
    cipher128.encryptor()
    cipher192 = Cipher(algorithms.AES(b"0123456789abcdef01234567"), modes.CBC(iv))
    cipher192.encryptor()
    dynamic_cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    dynamic_cipher.encryptor()
