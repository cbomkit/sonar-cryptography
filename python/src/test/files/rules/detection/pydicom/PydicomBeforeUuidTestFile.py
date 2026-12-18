from pydicom.uid import generate_uid


def before_uuid():
    generate_uid(prefix=None)  # Noncompliant {{(MessageDigest) SHA-512}}
    generate_uid(None, ["abc"])  # Noncompliant {{(MessageDigest) SHA-512}}
    generate_uid(prefix="invalid")
