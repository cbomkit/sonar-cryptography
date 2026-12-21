from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, rsa


# Each class below is read through a receiver that can hold another module or class at run time,
# so the analysis must not choose one. Only the two controls at the end are resolved. The file
# has no setattr() or object.__setattr__(), which would leave every attribute unresolved; those
# are covered by ReflectiveWritesTestFile.py.
class Switcher:
    def switch(self):
        self.curve_module = rsa


class Borrower:
    curve_module = ec
    switch = Switcher.switch

    def generate_key(self):
        return self.curve_module.generate_private_key(ec.SECP256R1())


class Lender:
    key_class = ed25519.Ed25519PrivateKey

    def generate_key(self):
        return self.key_class.generate()


class Lent:
    generate_key = Lender.generate_key


class Registered:
    algorithm = ec

    @classmethod
    def generate_key(cls):
        return cls.algorithm.generate_private_key(ec.SECP256R1())


class Outer:
    class Registered(Registered):
        pass


class Initialised:
    def __init__(self):
        self.backend = ec


class Delegating(Initialised):
    def __init__(self):
        Initialised.__init__(self)

    def generate_key(self):
        return self.backend.generate_private_key(ec.SECP256R1())  # Noncompliant {{(PrivateKey) EC-secp256r1}}


class Named:
    provider = ec

    def generate_key(self):
        print(type(self).__name__)
        return self.provider.generate_private_key(ec.SECP256R1())  # Noncompliant {{(PrivateKey) EC-secp256r1}}


# Two unrelated classes that write an attribute of the same name: the analysis does not tell them
# apart, so it leaves both unresolved rather than risk mixing them up.
class FirstHolder:
    shared = ed25519.Ed25519PrivateKey

    def generate_key(self):
        return self.shared.generate()


class SecondHolder:
    shared = ed448.Ed448PrivateKey
