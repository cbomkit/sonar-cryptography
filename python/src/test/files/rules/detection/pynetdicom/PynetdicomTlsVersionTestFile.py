import ssl
from pynetdicom import AE
from other_lib import SSLContext as OtherContext


# --- a version is stated: the context can negotiate exactly one ---------------------------------


def protocol_constant():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1_2)
    ae = AE()
    return ae.associate("127.0.0.1", 11112, tls_args=(ctx, "localhost"))  # Noncompliant {{(Protocol) DICOM}}


def protocol_keyword():
    ctx = ssl.SSLContext(protocol=ssl.PROTOCOL_TLSv1_1)
    ae = AE()
    return ae.start_server(("", 11112), ssl_context=ctx)  # Noncompliant {{(Protocol) DICOM}}


def inline_context():
    ae = AE()
    return ae.make_server(("", 11112), ssl_context=ssl.SSLContext(ssl.PROTOCOL_TLSv1))  # Noncompliant {{(Protocol) DICOM}}


# The pattern of pynetdicom's own TLS tests (test_transport.py)
def pinned_server():
    context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    context.verify_mode = ssl.CERT_REQUIRED
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.maximum_version = ssl.TLSVersion.TLSv1_3
    ae = AE()
    return ae.start_server(("localhost", 11112), block=False, ssl_context=context)  # Noncompliant {{(Protocol) DICOM}}


def pinned_through_tuple_variable():
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    args = (ctx, "localhost")
    ae = AE()
    return ae.associate("127.0.0.1", 11112, tls_args=args)  # Noncompliant {{(Protocol) DICOM}}


def pinned_call_inside_branch(connect):
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    ae = AE()
    if connect:
        return ae.associate("127.0.0.1", 11112, tls_args=(ctx, "localhost"))  # Noncompliant {{(Protocol) DICOM}}


# SSL is not TLS: the protocol actually offered is reported
def sslv3_constant():
    ctx = ssl.SSLContext(ssl.PROTOCOL_SSLv3)
    ae = AE()
    return ae.associate("127.0.0.1", 11112, tls_args=(ctx, "localhost"))  # Noncompliant {{(Protocol) DICOM}}


# --- TLS without a version: the code does not pin one -------------------------------------------


def default_context():
    ctx = ssl.create_default_context()
    ae = AE()
    return ae.associate("127.0.0.1", 11112, tls_args=(ctx, "localhost"))  # Noncompliant {{(Protocol) DICOM}}


def generic_server_protocol():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ae = AE()
    return ae.start_server(("", 11112), ssl_context=ctx)  # Noncompliant {{(Protocol) DICOM}}


# "TLS 1.2 or newer" negotiates TLS 1.3 with any current peer
def minimum_only():
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ae = AE()
    return ae.associate("127.0.0.1", 11112, tls_args=(ctx, "localhost"))  # Noncompliant {{(Protocol) DICOM}}


def maximum_only():
    ctx = ssl.create_default_context()
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ae = AE()
    return ae.associate("127.0.0.1", 11112, tls_args=(ctx, "localhost"))  # Noncompliant {{(Protocol) DICOM}}


def range_of_versions():
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ae = AE()
    return ae.associate("127.0.0.1", 11112, tls_args=(ctx, "localhost"))  # Noncompliant {{(Protocol) DICOM}}


def computed_bounds(version):
    ctx = ssl.create_default_context()
    ctx.minimum_version = version
    ctx.maximum_version = version
    ae = AE()
    return ae.associate("127.0.0.1", 11112, tls_args=(ctx, "localhost"))  # Noncompliant {{(Protocol) DICOM}}


def conflicting_bounds():
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ae = AE()
    return ae.associate("127.0.0.1", 11112, tls_args=(ctx, "localhost"))  # Noncompliant {{(Protocol) DICOM}}


def conditional_bound(strict):
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    if strict:
        ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ae = AE()
    return ae.associate("127.0.0.1", 11112, tls_args=(ctx, "localhost"))  # Noncompliant {{(Protocol) DICOM}}


def bounds_after_call():
    ctx = ssl.create_default_context()
    ae = AE()
    assoc = ae.associate("127.0.0.1", 11112, tls_args=(ctx, "localhost"))  # Noncompliant {{(Protocol) DICOM}}
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    return assoc


def rebound_context():
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx = ssl.create_default_context()
    ae = AE()
    return ae.associate("127.0.0.1", 11112, tls_args=(ctx, "localhost"))  # Noncompliant {{(Protocol) DICOM}}


# --- no TLS at all: the context does not certainly exist ----------------------------------------


# A class named SSLContext from elsewhere, without type information, says nothing
def other_library_context():
    ae = AE()
    return ae.start_server(("", 11112), ssl_context=OtherContext(ssl.PROTOCOL_TLSv1_2))  # Noncompliant {{(Protocol) DICOM}}


def shadowed_protocol():
    PROTOCOL_TLSv1_2 = ssl.PROTOCOL_TLS_CLIENT
    ctx = ssl.SSLContext(PROTOCOL_TLSv1_2)
    return AE().associate("localhost", 11112, tls_args=(ctx, "localhost"))  # Noncompliant {{(Protocol) DICOM}}


def imported_protocol():
    from ssl import PROTOCOL_TLSv1_2 as TLS12, SSLContext as Context
    return AE().make_server(("", 11112), ssl_context=Context(TLS12))  # Noncompliant {{(Protocol) DICOM}}


def chained_bounds():
    from ssl import TLSVersion as Version
    ctx = ssl.create_default_context()
    ctx.minimum_version = ctx.maximum_version = Version.TLSv1_3
    return AE().associate("localhost", 11112, tls_args=(ctx, "localhost"))  # Noncompliant {{(Protocol) DICOM}}


def conditional_override(reset):
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    if reset:
        ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    return AE().associate("localhost", 11112, tls_args=(ctx, "localhost"))  # Noncompliant {{(Protocol) DICOM}}


def widened_through_alias():
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    alias = ctx
    alias.maximum_version = ssl.TLSVersion.TLSv1_3
    return AE().associate("localhost", 11112, tls_args=(ctx, "localhost"))  # Noncompliant {{(Protocol) DICOM}}


def sslv3_bounds():
    ctx = ssl.create_default_context()
    ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.SSLv3
    return AE().make_server(("", 11112), ssl_context=ctx)  # Noncompliant {{(Protocol) DICOM}}


def configure_after_pair_creation():
    ctx: ssl.SSLContext = ssl.create_default_context()
    pair = (ctx, "localhost")
    ae = AE()
    ae.associate("localhost", 11112, tls_args=pair)  # Noncompliant {{(Protocol) DICOM}}
    ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    ae.associate("localhost", 11112, tls_args=pair)  # Noncompliant {{(Protocol) DICOM}}


def qualified_settings(override):
    from other_lib import TLSVersion
    ae = AE()
    protocol = ssl.PROTOCOL_TLSv1_2
    ae.start_server(("", 11112), ssl_context=ssl.SSLContext(protocol))  # Noncompliant {{(Protocol) DICOM}}
    ctx = ssl.create_default_context()
    ctx.minimum_version = ctx.maximum_version = TLSVersion.TLSv1_3
    ae.start_server(("", 11112), ssl_context=ctx)  # Noncompliant {{(Protocol) DICOM}}
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.minimum_version = server.maximum_version = ssl.TLSVersion.TLSv1_3
    if override:
        server.verify_mode = ssl.CERT_REQUIRED
    ae.start_server(("", 11112), ssl_context=server)  # Noncompliant {{(Protocol) DICOM}}


def only_known_constants():
    ae = AE()
    ae.start_server(("", 11112), ssl_context=ssl.SSLContext("ssl.PROTOCOL_TLSv1_2"))  # Noncompliant {{(Protocol) DICOM}}
    ctx = ssl.create_default_context()
    ctx.minimum_version = ctx.maximum_version = "ssl.TLSVersion.TLSv1_2"
    ae.start_server(("", 11112), ssl_context=ctx)  # Noncompliant {{(Protocol) DICOM}}
    ctx = ssl.create_default_context()
    ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.MAXIMUM_SUPPORTED
    ae.start_server(("", 11112), ssl_context=ctx)  # Noncompliant {{(Protocol) DICOM}}
    ae.start_server(("", 11112), ssl_context=ssl.SSLContext(ssl.PROTOCOL_TLSv1_3))  # Noncompliant {{(Protocol) DICOM}}
