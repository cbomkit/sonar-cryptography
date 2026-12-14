from Crypto.Signature import eddsa
from Crypto.Hash import SHA512

h = SHA512.new(b'some message')  # Noncompliant {{(MessageDigest) SHA-512}}
signature = b'some signature'
raw_public_bytes = b"\x01" * 32
public_key = eddsa.import_public_key(raw_public_bytes)
verifier = eddsa.new(key=public_key, mode='rfc8032')                       # Noncompliant {{(Signature) EdDSA}}

try:
    verifier.verify(msg_or_hash=h, signature=signature)
    print("The message is authentic")
except ValueError:
    print("The message is not authentic")
