from pydicom.uid import generate_uid


def legacy_defaults():
    generate_uid()  # Noncompliant {{(MessageDigest) SHA-512}}
    generate_uid(entropy_srcs=None)  # Noncompliant {{(MessageDigest) SHA-512}}
    generate_uid(prefix="1.2.3.")  # Noncompliant {{(MessageDigest) SHA-512}}
    generate_uid(prefix=None)
    generate_uid(prefix=None, entropy_srcs=["x"])
    generate_uid(prefix="invalid")


def longer_prefix():
    generate_uid("1.2345678901234567890123456789012345678901234567890123.", [])  # Noncompliant {{(MessageDigest) SHA-512}}
