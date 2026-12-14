from cryptography.fernet import Fernet
from Crypto.Hash import SHA256
from Cryptodome.Hash import SHA512

def encrypt(data):
    key = Fernet.generate_key()
    return Fernet(key).encrypt(data)

SHA256.new()
SHA512.new()
