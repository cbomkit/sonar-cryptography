from cryptography.hazmat.primitives.asymmetric import ec


def alternatives(flag, curve):
    ec.generate_private_key(  # Noncompliant {{SECP256R1}} {{SECP521R1}}
        flag and ec.SECP256R1() or ec.SECP521R1()
    )


ec.generate_private_key(256 or 384)  # Noncompliant {{256}} {{384}}

ec.generate_private_key(  # Noncompliant {{SECP192R1}} {{SECP384R1}}
    ec.SECP384R1() | ec.SECP192R1()
)

CURVE = ec.SECP384R1()
ec.generate_private_key(CURVE | CURVE)  # Noncompliant {{SECP384R1}}

PART = "ab"
ec.generate_private_key("P-" + "2" + "56")  # Noncompliant {{P-256}}
ec.generate_private_key(PART + PART)  # Noncompliant {{abab}}


def overwritten(override):
    prefix = "P-"
    prefix = "K-"
    ec.generate_private_key(prefix + "256")  # Noncompliant {{K-256}}
    prefix = override
    ec.generate_private_key(prefix + "256")


def unknown(size, name):
    ec.generate_private_key(size | 64)
    ec.generate_private_key(name + "256")
    ec.generate_private_key("P-256" | name)
    ec.generate_private_key(name | ec.SECP384R1())


ec.generate_private_key(("P-" or "K-") + "256")

ec.generate_private_key(ec.SECP384R1() + ec.SECP192R1())
ec.generate_private_key(ec.SECP384R1() - ec.SECP192R1())
ec.generate_private_key(b"P-" + b"256")
ec.generate_private_key(("P-" + "256")[0])
