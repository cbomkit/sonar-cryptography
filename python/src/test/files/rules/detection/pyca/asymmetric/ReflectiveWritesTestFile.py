from cryptography.hazmat.primitives.asymmetric import ec, rsa


# A setattr() or object.__setattr__() anywhere in the file can write any attribute, so no class
# attribute in the file is resolved.
class Frozen:
    binding = ec

    def freeze(self):
        object.__setattr__(self, "binding", rsa)

    def generate_key(self):
        return self.binding.generate_private_key(ec.SECP256R1())


class Unrelated:
    curve_module = ec

    def generate_key(self):
        return self.curve_module.generate_private_key(ec.SECP256R1())
