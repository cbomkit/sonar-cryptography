import ssl
from pynetdicom import AE


def client_tls_args_keyword():
    ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH)
    ae = AE()
    assoc = ae.associate("127.0.0.1", 11112, tls_args=(ctx, "localhost"))  # Noncompliant {{(Protocol) DICOM}}
    return assoc


def client_tls_args_positional():
    ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH)
    ae = AE()
    assoc = ae.associate("127.0.0.1", 11112, None, "ANY-SCP", 16382, None, None, (ctx, "localhost"))  # Noncompliant {{(Protocol) DICOM}}
    return assoc


def client_tls_args_variable():
    ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH)
    tls_args = (ctx, "localhost")
    ae = AE()
    assoc = ae.associate("127.0.0.1", 11112, ae_title="STORESCP", tls_args=tls_args)  # Noncompliant {{(Protocol) DICOM}}
    return assoc


def client_without_tls():
    ae = AE()
    assoc = ae.associate("127.0.0.1", 11112)  # Noncompliant {{(Protocol) DICOM}}
    return assoc


def client_tls_none():
    ae = AE()
    assoc = ae.associate("127.0.0.1", 11112, tls_args=None)  # Noncompliant {{(Protocol) DICOM}}
    return assoc


def client_tls_unknown(tls):
    ae = AE()
    assoc = ae.associate("127.0.0.1", 11112, tls_args=tls)  # Noncompliant {{(Protocol) DICOM}}
    return assoc


def client_tls_rebound(ctx):
    tls = (ctx, "localhost")
    tls = None
    ae = AE()
    assoc = ae.associate("127.0.0.1", 11112, tls_args=tls)  # Noncompliant {{(Protocol) DICOM}}
    return assoc


# The example of pynetdicom's user guide, "Using TLS connections"
def documented_example():
    from pynetdicom.sop_class import Verification

    ae = AE()
    ae.add_requested_context(Verification)

    # Create the SSLContext, your requirements may vary
    ssl_cx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH, cafile='server.crt')
    ssl_cx.verify_mode = ssl.CERT_REQUIRED
    ssl_cx.load_cert_chain(certfile='client.crt', keyfile='client.key')

    assoc = ae.associate("127.0.0.1", 11112, tls_args=(ssl_cx, None))  # Noncompliant {{(Protocol) DICOM}}

    if assoc.is_established:
        assoc.release()


def client_tls_args_list():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ae = AE()
    return ae.associate("127.0.0.1", 11112, tls_args=[ctx, "localhost"])  # Noncompliant {{(Protocol) DICOM}}


def tls_args_or_none(use_tls):
    if use_tls:
        return (ssl.create_default_context(), "localhost")
    return None


# A project helper may return None: its result is no statement
def client_tls_args_helper(use_tls):
    ae = AE()
    return ae.associate("127.0.0.1", 11112, tls_args=tls_args_or_none(use_tls))  # Noncompliant {{(Protocol) DICOM}}


# So may a call into code without type information
def client_tls_args_unknown_call(config):
    ae = AE()
    return ae.associate("127.0.0.1", 11112, tls_args=config.build_tls_args())  # Noncompliant {{(Protocol) DICOM}}


def client_tls_args_conditional(use_tls):
    ctx = ssl.create_default_context()
    ae = AE()
    return ae.associate("127.0.0.1", 11112, tls_args=(ctx, None) if use_tls else None)  # Noncompliant {{(Protocol) DICOM}}


# A literal has no wrap_socket: pynetdicom fails instead of connecting (its test_no_ssl_scu)
def client_tls_args_not_a_context():
    ae = AE()
    return ae.associate("localhost", 11112, tls_args=(["random", "object"], None))  # Noncompliant {{(Protocol) DICOM}}


def client_tls_args_none_context():
    ae = AE()
    return ae.associate("localhost", 11112, tls_args=(None, "localhost"))  # Noncompliant {{(Protocol) DICOM}}


def no_context():
    return None


def unknown_context(self, ctx):
    ae = AE()
    ae.associate("localhost", 11112, tls_args=(ctx, "localhost"))  # Noncompliant {{(Protocol) DICOM}}
    ae.associate("localhost", 11112, tls_args=(self.ctx, "localhost"))  # Noncompliant {{(Protocol) DICOM}}
    ae.associate("localhost", 11112, tls_args=(no_context(), "localhost"))  # Noncompliant {{(Protocol) DICOM}}
    ae.associate("localhost", 11112, tls_args=(ssl.create_default_context(),))  # Noncompliant {{(Protocol) DICOM}}


def imported_entity():
    from pynetdicom.ae import ApplicationEntity as Entity
    from ssl import create_default_context as create
    return Entity().associate("localhost", 11112, tls_args=(create(), None))  # Noncompliant {{(Protocol) DICOM}}


def wrong_slot_or_shape(hostnames):
    ctx = ssl.create_default_context()
    ae = AE()
    ae.associate("localhost", 11112, tls_args=(None, ctx))  # Noncompliant {{(Protocol) DICOM}}
    ae.associate("localhost", 11112, tls_args=ctx)  # Noncompliant {{(Protocol) DICOM}}
    ae.associate("localhost", 11112, tls_args=(ctx, *hostnames))  # Noncompliant {{(Protocol) DICOM}}
