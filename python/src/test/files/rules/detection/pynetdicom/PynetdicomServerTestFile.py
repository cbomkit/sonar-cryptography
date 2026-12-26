import ssl
from pynetdicom import AE


def start_server_tls():
    ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    ae = AE()
    server = ae.start_server(("127.0.0.1", 11112), block=False, ssl_context=ctx)  # Noncompliant {{(Protocol) DICOM}}
    return server


def start_server_tls_inline():
    ae = AE()
    return ae.start_server(("", 11112), ssl_context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER))  # Noncompliant {{(Protocol) DICOM}}


def start_server_positional():
    ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    ae = AE()
    return ae.start_server(("", 11112), False, ctx)  # Noncompliant {{(Protocol) DICOM}}


def start_server_plain():
    ae = AE()
    return ae.start_server(("127.0.0.1", 11112), block=False)  # Noncompliant {{(Protocol) DICOM}}


def start_server_none():
    ae = AE()
    return ae.start_server(("127.0.0.1", 11112), ssl_context=None)  # Noncompliant {{(Protocol) DICOM}}


def make_server_tls():
    ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    ae = AE()
    return ae.make_server(("", 11112), ssl_context=ctx)  # Noncompliant {{(Protocol) DICOM}}


def make_server_plain():
    ae = AE()
    return ae.make_server(("", 11112))  # Noncompliant {{(Protocol) DICOM}}


def make_server_parameter(ctx):
    ae = AE()
    return ae.make_server(("", 11112), ssl_context=ctx)  # Noncompliant {{(Protocol) DICOM}}


# The example of pynetdicom's user guide, "Association Acceptance - TLS"
def documented_example():
    from pynetdicom.sop_class import Verification

    ae = AE()
    ae.add_supported_context(Verification)

    # Create the SSLContext, your requirements may vary
    ssl_cx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    ssl_cx.verify_mode = ssl.CERT_REQUIRED
    ssl_cx.load_cert_chain(certfile='server.crt', keyfile='server.key')
    ssl_cx.load_verify_locations(cafile='client.crt')

    server = ae.start_server(("127.0.0.1", 11112), block=False, ssl_context=ssl_cx)  # Noncompliant {{(Protocol) DICOM}}
    return server


def context_or_none(use_tls):
    return ssl.create_default_context(ssl.Purpose.CLIENT_AUTH) if use_tls else None


# A project helper may return None: its result is no statement
def start_server_helper(use_tls):
    ae = AE()
    return ae.start_server(("", 11112), block=False, ssl_context=context_or_none(use_tls))  # Noncompliant {{(Protocol) DICOM}}


def make_server_conditional(use_tls):
    ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    ae = AE()
    return ae.make_server(("", 11112), ssl_context=ctx if use_tls else None)  # Noncompliant {{(Protocol) DICOM}}


def make_server_attribute(self):
    ae = AE()
    return ae.make_server(("", 11112), ssl_context=self.ssl_context)  # Noncompliant {{(Protocol) DICOM}}


def make_server_server_class(server_class):
    ae = AE()
    return ae.make_server(("", 11112), ssl_context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER), server_class=server_class)  # Noncompliant {{(Protocol) DICOM}}


# A literal has no wrap_socket: pynetdicom fails instead of listening (its test_no_ssl_scp)
def start_server_not_a_context():
    ae = AE()
    return ae.start_server(("localhost", 11112), block=False, ssl_context=["random", "object"])  # Noncompliant {{(Protocol) DICOM}}


class Unrelated:
    pass


def wrong_object():
    ae = AE()
    ae.start_server(("", 11112), ssl_context=Unrelated())  # Noncompliant {{(Protocol) DICOM}}
    ae.make_server(("", 11112), ssl_context=(ssl.create_default_context(), None))  # Noncompliant {{(Protocol) DICOM}}


def annotated():
    ctx: ssl.SSLContext = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    return AE().make_server(("", 11112), ssl_context=ctx)  # Noncompliant {{(Protocol) DICOM}}
