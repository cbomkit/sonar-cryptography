from Crypto.Hash import SHA512

hash_sha512 = SHA512.new(truncate="384") # Noncompliant {{(MessageDigest) SHA-512}}
SHA512.new(truncate="0256")  # Noncompliant {{(MessageDigest) SHA-512}}
SHA512.new(truncate="+256")  # Noncompliant {{(MessageDigest) SHA-512}}
SHA512.new(truncate=256)  # Noncompliant {{(MessageDigest) SHA-512}}
SHA512.new(truncate=b"256")  # Noncompliant {{(MessageDigest) SHA-512}}

def digest(option):
    return SHA512.new(truncate=option)  # Noncompliant {{(MessageDigest) SHA-512}}

digest(256)
