import ssl
from pynetdicom import AE
from other_lib import AE as OtherAE


def successive_bindings(override):
    ae = AE()
    protocol = ssl.PROTOCOL_TLSv1_2
    ctx = ssl.SSLContext(protocol)
    pair = (ctx, "localhost")
    protocol = ssl.PROTOCOL_TLSv1
    ctx = ssl.create_default_context()
    ae.associate("localhost", 11112, tls_args=pair)  # Noncompliant {{(Protocol) DICOM}}
    ae.start_server(("", 11112), ssl_context=ctx)  # Noncompliant {{(Protocol) DICOM}}

    alias = ctx
    alias.minimum_version = alias.maximum_version = ssl.TLSVersion.TLSv1_3
    alias = None
    ae.make_server(("", 11112), None, None, ctx)  # Noncompliant {{(Protocol) DICOM}}
    ae.associate("localhost", 11112, tls_args=pair)  # Noncompliant {{(Protocol) DICOM}}

    pair = [ctx, None]
    saved = pair
    saved[0] = None
    ae.associate("localhost", 11112, tls_args=pair)  # Noncompliant {{(Protocol) DICOM}}
    if override:
        ctx = None
    ae.start_server(("", 11112), ssl_context=ctx)  # Noncompliant {{(Protocol) DICOM}}

    ae = OtherAE()
    ae.associate("localhost", 11112, tls_args=(ssl.create_default_context(), None))
    ae = AE()
    ae.make_server(("", 11112), ssl_context=ssl.SSLContext())  # Noncompliant {{(Protocol) DICOM}}
