import hashlib
import hashlib as hashes
from hashlib import md5 as checksum
from hashlib import sha256
from another_module import md5

hashlib.md5(b"x")  # Noncompliant {{(MessageDigest) MD5}}
checksum().hexdigest()  # Noncompliant {{(MessageDigest) MD5}}
hashes.sha1(b"x")  # Noncompliant {{(MessageDigest) SHA-1}}
sha256(b"x").digest()  # Noncompliant {{(MessageDigest) SHA-256}}
hashlib.new("md5", b"x")  # Noncompliant {{(MessageDigest) MD5}}
hashes.new(name="sha512")  # Noncompliant {{(MessageDigest) SHA-512}}
hashlib.new("SHA-384")  # Noncompliant {{(MessageDigest) SHA-384}}
hashlib.new("shake_256")  # Noncompliant {{(ExtendableOutputFunction) SHAKE256}}
hashlib.sha3_256()  # Noncompliant {{(MessageDigest) SHA3-256}}
hashlib.shake_128(b"x")  # Noncompliant {{(ExtendableOutputFunction) SHAKE128}}
hashlib.blake2b()  # Noncompliant {{(MessageDigest) BLAKE2b}}
hashlib.blake2s()  # Noncompliant {{(MessageDigest) BLAKE2s}}
hashlib.sha224()  # Noncompliant {{(MessageDigest) SHA-224}}
hashlib.sha384()  # Noncompliant {{(MessageDigest) SHA-384}}
hashlib.sha512()  # Noncompliant {{(MessageDigest) SHA-512}}
hashlib.sha3_224()  # Noncompliant {{(MessageDigest) SHA3-224}}
hashlib.sha3_384()  # Noncompliant {{(MessageDigest) SHA3-384}}
hashlib.sha3_512()  # Noncompliant {{(MessageDigest) SHA3-512}}
hashlib.shake_256()  # Noncompliant {{(ExtendableOutputFunction) SHAKE256}}

md5(b"x")
hashlib.new("unknown")
hashlib.new("TupleHash128")
hashlib.new("256")
hashlib.new(b"md5")

def unresolved(other, algorithm):
    other.md5(b"x")
    hashlib.new(algorithm, b"md5")

def shadowed(hashlib):
    hashlib.md5(b"x")
