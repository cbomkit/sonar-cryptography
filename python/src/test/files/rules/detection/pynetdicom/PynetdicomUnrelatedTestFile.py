from pynetdicom import AE
from other_lib import AE as OtherAE


def other_library():
    ae = OtherAE()
    return ae.associate("127.0.0.1", 11112, tls_args=(1, 2))


def other_method():
    ae = AE()
    ae.add_requested_context("1.2.840.10008.1.1")
    ae.shutdown()


def serve(make_server, app):
    return make_server("", 8000, app)


def web_server(app):
    from wsgiref.simple_server import make_server
    return serve(make_server, app)


def unknown_receivers(server, obj):
    server.start_server(("", 11112))
    obj.associate("x", 1)
    obj.generate_uid(entropy_srcs=["a"])
