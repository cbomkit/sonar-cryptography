from cryptography.hazmat.primitives.ciphers.aead import AESGCM

AES_KEY_SIZE_BYTES = 32
HALF = 16

# Constant multiplied into bits should not report anything except 256, and
# definitely not *both* 32 and 8 when it is neither
key_a = AESGCM.generate_key(  # Noncompliant {{(SecretKey) AES}}
    bit_length=AES_KEY_SIZE_BYTES * 8
)

key_b = AESGCM.generate_key(  # Noncompliant {{(SecretKey) AES}}
    bit_length=(HALF + HALF) * 8
)

key_c = AESGCM.generate_key(bit_length=2048 // 16)  # Noncompliant {{(SecretKey) AES}}
key_d = AESGCM.generate_key(bit_length=1 << 8)  # Noncompliant {{(SecretKey) AES}}
key_e = AESGCM.generate_key(128 | 64)  # Noncompliant {{(SecretKey) AES}}

key_f = AESGCM.generate_key(bit_length=UNKNOWN * 8)
key_g = AESGCM.generate_key(bit_length=256 / 2)
