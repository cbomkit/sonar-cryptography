from cryptography.hazmat.primitives.asymmetric import dh

try:
    from cryptography.hazmat.primitives.asymmetric import ec
except ImportError:
    ec = None


# A call on `ec` only succeeds when the import did, so the fallback adds nothing.
def optional():
    return ec.generate_private_key(ec.SECP256R1())  # Noncompliant {{(PrivateKey) EC-secp256r1}}


# Calls whose receiver can hold more than one value stay unresolved.
def branches(flag):
    if flag:
        params = dh.generate_parameters(generator=2, key_size=2048)
    else:
        params = dh.generate_parameters(generator=5, key_size=2048)
    return params.generate_private_key()


def numbers(p, g):
    return dh.DHParameterNumbers(p, g).parameters().generate_private_key()
