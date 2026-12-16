import ssl
from pynetdicom import AE


def before_tls():
    ae = AE()
    ae.associate("localhost", 11112)  # Noncompliant {{(Protocol) DICOM}}
    ae.associate("localhost", 11112, tls_args=(ssl.create_default_context(), None))  # Noncompliant {{(Protocol) DICOM}}
    ae.start_server(("", 11112), ssl_context=ssl.create_default_context())
    ae.make_server(("", 11112))
