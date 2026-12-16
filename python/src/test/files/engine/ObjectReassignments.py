import ssl
from transport import Client, Other


def connect():
    client = Client()
    ctx = ssl.create_default_context()
    saved = ctx
    pair = (ctx, "localhost")
    client.connect(context=ctx)  # Noncompliant {{default(-) min=- max=-}}

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    saved.minimum_version = ssl.TLSVersion.TLSv1_2
    client.connect(context=ctx)  # Noncompliant {{context(ssl.PROTOCOL_TLS_CLIENT) min=- max=-}}
    client.connect(pair=pair)  # Noncompliant {{default(-) min=ssl.TLSVersion.TLSv1_2 max=-}}

    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    client.connect(context=saved)  # Noncompliant {{default(-) min=ssl.TLSVersion.TLSv1_2 max=-}}
    pair = (ctx, "other")
    client.connect(pair=pair)  # Noncompliant {{context(ssl.PROTOCOL_TLS_CLIENT) min=ssl.TLSVersion.TLSv1_3 max=-}}


def annotated():
    client: Client = Client()
    protocol = ssl.PROTOCOL_TLS_CLIENT
    ctx = ssl.SSLContext(protocol)
    args: list = [ctx, "host"]
    saved = args
    protocol = ssl.PROTOCOL_TLS_SERVER
    ctx: ssl.SSLContext = ssl.SSLContext(protocol)
    args = [ctx, "other"]
    version = ssl.TLSVersion.TLSv1_2
    ctx.maximum_version = version
    version = ssl.TLSVersion.TLSv1_3
    client.connect(args)  # Noncompliant {{context(ssl.PROTOCOL_TLS_SERVER) min=- max=ssl.TLSVersion.TLSv1_2}}
    args.reverse()
    client.connect(args)  # Noncompliant {{no object}}
    client.connect(saved)  # Noncompliant {{context(ssl.PROTOCOL_TLS_CLIENT) min=- max=-}}


def read_before_assignment():
    ctx = ssl.create_default_context(purpose=ssl.Purpose.CLIENT_AUTH)
    ctx = (ctx, "localhost")
    Client().connect(pair=ctx)  # Noncompliant {{default(ssl.Purpose.CLIENT_AUTH) min=- max=-}}


def receivers(unknown):
    ctx = ssl.create_default_context()
    client = Client()
    client.connect(context=ctx)  # Noncompliant {{default(-) min=- max=-}}
    client = Other()
    client.connect(context=ctx)
    client = Client()
    client.connect(context=ctx)  # Noncompliant {{default(-) min=- max=-}}
    client = unknown
    client.connect(context=ctx)
