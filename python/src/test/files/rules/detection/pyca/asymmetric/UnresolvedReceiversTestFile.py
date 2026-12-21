from cryptography.hazmat.primitives.asymmetric import dh, dsa, ec, ed448, ed25519, rsa, x25519
from cryptography.hazmat.primitives.asymmetric import ec as keymod


# Issue #775: the receiver is the module, an alias, a class attribute through cls or self, or a
# parameter with a single caller. Each key generation is the only finding on its line.
def module():
    rsa.generate_private_key(public_exponent=65537, key_size=2048)  # Noncompliant {{(PrivateKey) RSA}}
    dsa.generate_private_key(key_size=2048)  # Noncompliant {{(PrivateKey) DSA}}
    ec.generate_private_key(ec.SECP256R1())  # Noncompliant {{(PrivateKey) EC-secp256r1}}
    dh.generate_parameters(generator=2, key_size=1024).generate_private_key()  # Noncompliant {{(PrivateKey) FFDH}}
    ed25519.Ed25519PrivateKey.generate()  # Noncompliant {{(PrivateKey) Ed25519}}
    x25519.X25519PrivateKey.generate()  # Noncompliant {{(KeyAgreement) x25519}}


def alias():
    return keymod.generate_private_key(keymod.SECP256R1())  # Noncompliant {{(PrivateKey) EC-secp256r1}}


# An attribute is resolved only when the whole file writes it once, so each class below uses its
# own attribute name.
class ECKey:
    binding = ec

    @classmethod
    def generate_key(cls, crv="P-256"):
        return cls.binding.generate_private_key(ec.SECP256R1())  # Noncompliant {{(PrivateKey) EC-secp256r1}}


class RSAKey:
    rsa_module = rsa

    @classmethod
    def generate_key(cls):
        return cls.rsa_module.generate_private_key(public_exponent=65537, key_size=2048)  # Noncompliant {{(PrivateKey) RSA}}


class DSAKey:
    def __init__(self):
        self.dsa_module = dsa

    def generate_key(self):
        return self.dsa_module.generate_private_key(key_size=2048)  # Noncompliant {{(PrivateKey) DSA}}


class DHKey:
    dh_module = dh

    def generate_key(self):
        return self.dh_module.generate_parameters(generator=2, key_size=1024).generate_private_key()  # Noncompliant {{(PrivateKey) FFDH}}


class OKPKey:
    signing = ed25519
    agreement = x25519

    @classmethod
    def generate_signing_key(cls):
        return cls.signing.Ed25519PrivateKey.generate()  # Noncompliant {{(PrivateKey) Ed25519}}

    @classmethod
    def generate_agreement_key(cls):
        return cls.agreement.X25519PrivateKey.generate()  # Noncompliant {{(KeyAgreement) x25519}}


def make_ec(key_module):
    return key_module.generate_private_key(ec.SECP256R1())  # Noncompliant {{(PrivateKey) EC-secp256r1}}


def make_x25519(agreement_module):
    return agreement_module.X25519PrivateKey.generate()  # Noncompliant {{(KeyAgreement) x25519}}


make_ec(ec)
make_x25519(x25519)


# A receiver that cannot be traced to one module produces nothing rather than a guess.
BINDINGS = {"key": ec}


def lookup(name):
    return BINDINGS[name].generate_private_key(ec.SECP256R1())


def unknown(factory):
    return factory.generate_private_key(ec.SECP256R1())


def several_callers(module):
    return module.generate_private_key(ec.SECP256R1())


several_callers(ec)
several_callers(rsa)


class Overwritten:
    overwritten = ec

    def switch(self):
        self.overwritten = rsa

    def generate_key(self):
        return self.overwritten.generate_private_key(ec.SECP256R1())


class Base:
    overridden = ec

    @classmethod
    def generate_key(cls):
        return cls.overridden.generate_private_key(ec.SECP256R1())


class Derived(Base):
    overridden = rsa


class Static:
    unbound = ec

    @staticmethod
    def generate_key(cls):
        return cls.unbound.generate_private_key(ec.SECP256R1())


# A base or sibling base can supply the attribute instead of the class that reads it.
class InstanceDefault:
    def __init__(self):
        self.instance_default = ed448.Ed448PrivateKey


class ClassOverride(InstanceDefault):
    instance_default = ed25519.Ed25519PrivateKey

    def generate_key(self):
        return self.instance_default.generate()


class Mixin:
    mixed = ed448.Ed448PrivateKey


class Signer:
    mixed = ed25519.Ed25519PrivateKey

    @classmethod
    def generate_key(cls):
        return cls.mixed.generate()


class MixedSigner(Mixin, Signer):
    pass


class Upgrading:
    upgraded = ed448.Ed448PrivateKey

    def upgrade(self):
        self.upgraded = ed25519.Ed25519PrivateKey


class UpgradingKey(Upgrading):
    def generate_key(self):
        return self.upgraded.generate()


class Aliased:
    aliased = ed25519.Ed25519PrivateKey

    @classmethod
    def generate_key(cls):
        return cls.aliased.generate()


AliasedBase = Aliased


class AliasedSubclass(AliasedBase):
    aliased = ed448.Ed448PrivateKey


# Writes through an object, the class name or setattr() also change the attribute.
class Box:
    boxed = ec

    def generate_key(self):
        return self.boxed.generate_private_key(ec.SECP256R1())


box = Box()
box.boxed = rsa


class Retargeted:
    retargeted = ec

    def generate_key(self):
        return self.retargeted.generate_private_key(ec.SECP256R1())


Retargeted.retargeted = rsa


# A factory result held by an attribute, and a class attribute read through the class name.
class ParameterHolder:
    def __init__(self):
        self.params = dh.generate_parameters(generator=2, key_size=2048)

    def generate_key(self):
        return self.params.generate_private_key()  # Noncompliant {{(PrivateKey) FFDH}}


class Registry:
    curve_module = ec


def from_registry():
    return Registry.curve_module.generate_private_key(ec.SECP256R1())  # Noncompliant {{(PrivateKey) EC-secp256r1}}


# Calls that only share a method name with pyca.
class Report:
    def generate(self):
        return "report"


def render(report):
    return report.generate()


def build(builder):
    return builder.generate_private_key()
