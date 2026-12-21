from cryptography.hazmat.primitives.asymmetric.rsa import *
from .compat import *


# A relative wildcard import could supply or shadow the name.
def generate(e, n):
    return RSAPublicNumbers(e, n)
