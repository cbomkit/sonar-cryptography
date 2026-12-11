from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


def aes_xts_sizes(key):
    tweak = b"1234567890abcdef"

    # XTS takes a combined key with two AES keys of the same size.
    aes128 = algorithms.AES(b"0123456789abcdefABCDEFGHIJKLMNOP")
    Cipher(aes128, modes.XTS(tweak))  # Noncompliant {{(BlockCipher) AES-128-XTS}}

    key512 = b"0123456789abcdefghijklmnopqrstuvABCDEFGHIJKLMNOPQRSTUVWXYZ012345"
    Cipher(algorithms.AES(key512), modes.XTS(tweak))  # Noncompliant {{(BlockCipher) AES-256-XTS}}

    # Caller-supplied and unsupported combined lengths leave the size unspecified.
    Cipher(algorithms.AES(key), modes.XTS(tweak))  # Noncompliant {{(BlockCipher) AES-XTS}}
    Cipher(algorithms.AES(b"0123456789abcdef01234567"), modes.XTS(tweak))  # Noncompliant {{(BlockCipher) AES-XTS}}
