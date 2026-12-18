import ssl
from pynetdicom import AE


def connections():
    ae = AE()
    ae.start_server(("", 11112))  # Noncompliant {{(Protocol) DICOM}}
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1_2)
    ae.associate("localhost", 11113, tls_args=(ctx, "localhost"))  # Noncompliant {{(Protocol) DICOM}}
    ae.associate("localhost", 11114, tls_args=(ctx, "localhost"))  # Noncompliant {{(Protocol) DICOM}}
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.minimum_version = server.maximum_version = ssl.TLSVersion.TLSv1_3
    ae.make_server(("", 11115), ssl_context=server)  # Noncompliant {{(Protocol) DICOM}}
