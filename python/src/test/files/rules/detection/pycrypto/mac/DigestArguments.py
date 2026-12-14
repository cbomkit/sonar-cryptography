from Crypto.Hash import HMAC, SHA, SHA256 as D, MD5, SHA512
from custom import MD5 as unknown
from Cryptodome.Hash import HMAC as HMACX

def tag(key, digest):
    HMAC.new(key, digestmod=digest)  # Noncompliant {{(Mac) HMAC}}
    HMAC.new(key, digestmod=None)  # Noncompliant {{(Mac) HMAC-MD5}}
    HMAC.new(key, b'data', MD5)  # Noncompliant {{(Mac) HMAC-MD5}}
    HMAC.new(key, digestmod=D)  # Noncompliant {{(Mac) HMAC-SHA-256}}
    HMAC.new(key, digestmod=SHA)  # Noncompliant {{(Mac) HMAC-SHA-1}}
    HMAC.new(key,  # Noncompliant {{(Mac) HMAC-SHA-256}}
             digestmod=D.new())  # Noncompliant {{(MessageDigest) SHA-256}}
    HMAC.new(key, digestmod=unknown)  # Noncompliant {{(Mac) HMAC}}
    truncated = SHA512.new(truncate="256")  # Noncompliant {{(MessageDigest) SHA-512/256}}
    HMAC.new(key, digestmod=truncated)  # Noncompliant {{(Mac) HMAC-SHA-512/256}}
    HMACX.new(key, b'data', None)  # Noncompliant {{(Mac) HMAC-MD5}}
    HMACX.new(msg=b'data', key=key)  # Noncompliant {{(Mac) HMAC-MD5}}
    HMACX.new(key, b'data', digest)  # Noncompliant {{(Mac) HMAC}}
