import ssl
from ssl import SSLContext as Context, PROTOCOL_TLS_CLIENT as CLIENT, TLSVersion as Version
from transport import Client as Endpoint

client = Endpoint()
ctx = ssl.create_default_context()
pair = (ctx, "localhost")
client.connect(pair=pair)  # Noncompliant {{default(-) min=- max=-}}
ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_2
client.connect(pair=pair)  # Noncompliant {{default(-) min=ssl.TLSVersion.TLSv1_2 max=ssl.TLSVersion.TLSv1_2}}


def configured(connect):
    endpoint: Endpoint = Endpoint()
    protocol: int = CLIENT
    server: Context = Context(protocol=protocol)
    args: list = [server, "host"]
    alias = server
    version: Version = Version.TLSv1_3
    alias.minimum_version: Version = version
    if connect:
        endpoint.connect(args)  # Noncompliant {{context(ssl.PROTOCOL_TLS_CLIENT) min=ssl.TLSVersion.TLSv1_3 max=-}}
    server.maximum_version = version
    endpoint.connect(context=server)  # Noncompliant {{context(ssl.PROTOCOL_TLS_CLIENT) min=ssl.TLSVersion.TLSv1_3 max=ssl.TLSVersion.TLSv1_3}}


def inline():
    Endpoint().connect((ssl.create_default_context(), None))  # Noncompliant {{default(-) min=- max=-}}
    client.connect(context=Context(CLIENT))  # Noncompliant {{context(ssl.PROTOCOL_TLS_CLIENT) min=- max=-}}
    client.connect(reverse=[Context(CLIENT), ssl.create_default_context(cafile="ca", purpose=ssl.Purpose.CLIENT_AUTH)])  # Noncompliant {{default(ssl.Purpose.CLIENT_AUTH) min=- max=-}}


def distinct_instances():
    first = ssl.create_default_context()
    second = ssl.create_default_context()
    contexts: tuple = first, second
    first.minimum_version = Version.TLSv1_2
    second.maximum_version = Version.TLSv1_3
    client.connect(pair=contexts)  # Noncompliant {{default(-) min=ssl.TLSVersion.TLSv1_2 max=-}}
    client.connect(reverse=contexts)  # Noncompliant {{default(-) min=- max=ssl.TLSVersion.TLSv1_3}}


def constants(unknown):
    ctx = ssl.create_default_context(purpose=unknown)
    ctx.minimum_version = 2
    ctx.maximum_version = "custom"
    client.connect(context=ctx)  # Noncompliant {{default(-) min=2 max=custom}}
    client.connect(context=Context(17))  # Noncompliant {{context(17) min=- max=-}}
