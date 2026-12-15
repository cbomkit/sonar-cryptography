from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa


def assigned(data):
    signer = (rsa.generate_private_key(65537, 2048))  # Noncompliant
    recipient = rsa.generate_private_key(65537, 3072)  # Noncompliant
    rsa.generate_private_key(65537, 4096)  # Noncompliant
    signer.sign(data, padding.PKCS1v15(), hashes.SHA256())
    recipient.decrypt(data, padding.PKCS1v15())


def inline(data):
    signature = (rsa.generate_private_key(65537, 2048)).sign(data, padding.PKCS1v15(), hashes.SHA256())  # Noncompliant
    return rsa.generate_private_key(65537, 3072).decrypt(signature, padding.PKCS1v15())  # Noncompliant


def ciphers(data):
    first = Fernet.generate_key()  # Noncompliant
    second = Fernet.generate_key()  # Noncompliant
    unused = Fernet.generate_key()  # Noncompliant
    a = Fernet(first)
    b = Fernet(key=second)
    a.encrypt(unused)
    b.decrypt(data)
