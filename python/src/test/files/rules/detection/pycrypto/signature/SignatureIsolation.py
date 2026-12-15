from Crypto.Hash import SHA256, MD5
from Crypto.Signature import pkcs1_15, eddsa

def operations(key, other_key, message, signature):
    h = SHA256.new(message)  # Noncompliant
    unrelated = MD5.new(message)  # Noncompliant
    signer = pkcs1_15.new(key)  # Noncompliant
    verifier = eddsa.new(other_key, 'rfc8032')  # Noncompliant
    signer.sign(h)
    verifier.verify(msg_or_hash=message, signature=signature)
