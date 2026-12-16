import pydicom
from pydicom import uid
from pydicom.uid import generate_uid
from other_lib import generate_uid as other_generate_uid

ORG_ROOT = "1.2.826.0.1.3680043.10.543."


# --- SHA-512: entropy_srcs certainly given, prefix certainly a string ---------------------------


# The example of the generate_uid docstring
def documented_example():
    return generate_uid(entropy_srcs=['lorem', 'ipsum'])  # Noncompliant {{(MessageDigest) SHA-512}}


def remap_uid(ds):
    ds.SOPInstanceUID = pydicom.uid.generate_uid(entropy_srcs=[ds.SOPInstanceUID])  # Noncompliant {{(MessageDigest) SHA-512}}


def module_alias(ds):
    return uid.generate_uid(prefix="1.2.3.", entropy_srcs=[ds.StudyInstanceUID, "salt"])  # Noncompliant {{(MessageDigest) SHA-512}}


def positional(original):
    return generate_uid("1.2.3.", [original])  # Noncompliant {{(MessageDigest) SHA-512}}


def constant_prefix(original):
    return generate_uid(prefix=ORG_ROOT, entropy_srcs=[original])  # Noncompliant {{(MessageDigest) SHA-512}}


def sources_in_local(patient_id, original):
    sources = [patient_id, original]
    return generate_uid(entropy_srcs=sources)  # Noncompliant {{(MessageDigest) SHA-512}}


def empty_sources():
    return generate_uid(entropy_srcs=[])  # Noncompliant {{(MessageDigest) SHA-512}}


def aliased_function():
    from pydicom.uid import generate_uid as new_uid
    return new_uid(entropy_srcs=["a"], prefix="1.2.3.")  # Noncompliant {{(MessageDigest) SHA-512}}


# --- no hash, or not certainly one --------------------------------------------------------------


# random suffix from secrets.randbelow
def random_uid():
    return generate_uid()


def random_uid_with_prefix():
    return generate_uid(prefix=ORG_ROOT)


# prefix=None returns a 2.25. UUID and ignores entropy_srcs
def uuid_uid(original):
    return generate_uid(prefix=None, entropy_srcs=[original])


def positional_none_prefix(original):
    return generate_uid(None, [original])


def explicit_none_sources():
    return generate_uid(entropy_srcs=None)


# may be None
def sources_parameter(sources):
    return generate_uid(entropy_srcs=sources)


def sources_rebound(original, keep):
    sources = [original]
    if not keep:
        sources = None
    return generate_uid(entropy_srcs=sources)


# may be None
def prefix_parameter(prefix, original):
    return generate_uid(prefix=prefix, entropy_srcs=[original])


def other_library(original):
    return other_generate_uid(entropy_srcs=[original])


def invalid_prefixes():
    generate_uid(prefix="invalid", entropy_srcs=["a"])
    generate_uid("1.02.", ["a"])
    generate_uid("1.2.3", ["a"])
    generate_uid("1.2345678901234567890123456789012345678901234567890123.", [])
    generate_uid("1.23456789012345678901234567890123456789012345678901234567890123456.", ["a"])


def unpacked(kwargs):
    generate_uid(entropy_srcs=["a"], **kwargs)


def invalid_sources():
    # str.join fails before pydicom can hash the result.
    generate_uid(entropy_srcs=[None])
    generate_uid(entropy_srcs=["a", 42])
    generate_uid(entropy_srcs=[b"a"])
    sources = ["a"]
    sources[0] = None
    generate_uid(entropy_srcs=sources)


def successive_bindings(original):
    prefix = "1.2.3."
    sources = (original,)
    generate_uid(prefix, sources)  # Noncompliant {{(MessageDigest) SHA-512}}
    saved = sources
    sources = None
    generate_uid(prefix, sources)
    generate_uid(prefix, saved)  # Noncompliant {{(MessageDigest) SHA-512}}
    prefix = None
    generate_uid(prefix, saved)
