import ssl
from pynetdicom import AE


def legacy():
    ae = AE()
    ae.associate("localhost", 11112)  # Noncompliant {{(Protocol) DICOM}}
    ae.start_server(("", 11112), ssl_context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER))  # Noncompliant {{(Protocol) DICOM}}
    ae.make_server(("", 11112))
