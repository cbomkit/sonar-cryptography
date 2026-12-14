from cryptography.hazmat.primitives.asymmetric import ec

p256_key = ec.generate_private_key(ec.SECP256R1())  # Noncompliant {{Review this use of NIST P-256 for post-quantum migration.}}
p384_key = ec.generate_private_key(ec.SECP384R1())
k256_key = ec.generate_private_key(ec.SECP256K1())
