from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa


def sign_and_decrypt(message, ciphertext):
    key = rsa.generate_private_key(65537, 2048)  # Noncompliant {{(PrivateKey) RSA}}
    key.sign(message, padding.PKCS1v15(), hashes.SHA256())
    return key.decrypt(ciphertext, padding.PKCS1v15())


def decrypt_and_sign(ciphertext):
    key = rsa.generate_private_key(65537, 3072)  # Noncompliant {{(PrivateKey) RSA}}
    message = key.decrypt(
        ciphertext, padding.OAEP(padding.MGF1(hashes.SHA256()), hashes.SHA256(), None)
    )
    return key.sign(
        message,
        padding.PSS(padding.MGF1(hashes.SHA384()), padding.PSS.MAX_LENGTH),
        hashes.SHA384(),
    )
