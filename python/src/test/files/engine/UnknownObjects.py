import ssl
from transport import Client, Other
from unrelated import SSLContext, Client as Unrelated


def unknown(config, names, enabled):
    client = Client()
    context = ssl.create_default_context()
    client.connect((None, context))  # Noncompliant {{no object}}
    client.connect((context,))  # Noncompliant {{no object}}
    client.connect([context, "host", 3])  # Noncompliant {{no object}}
    client.connect([])  # Noncompliant {{no object}}
    client.connect((context, *names))  # Noncompliant {{no object}}
    client.connect([*names, context])  # Noncompliant {{no object}}
    client.connect(context)  # Noncompliant {{no object}}
    client.connect(context=(context, None))  # Noncompliant {{no object}}
    client.connect((config.context, None))  # Noncompliant {{no object}}
    client.connect(context=config.build())  # Noncompliant {{no object}}
    client.connect(context=ssl.Other().create_default_context())  # Noncompliant {{no object}}
    client.connect(context=SSLContext(ssl.PROTOCOL_TLS_CLIENT))  # Noncompliant {{no object}}
    client.connect(context=context if enabled else None)  # Noncompliant {{no object}}
    client.connect(context=ssl.SSLContext())  # Noncompliant {{no object}}
    client.connect((future, None))  # Noncompliant {{no object}}
    future = ssl.create_default_context()
    if enabled:
        conditional = ssl.create_default_context()
    client.connect(context=conditional)  # Noncompliant {{no object}}

    # A method with the same name, even on a sibling class, must not match.
    Other().connect(context=context)
    Unrelated().connect(context=context)
    config.connect(context=context)
    rebound = Client()
    rebound = Other()
    rebound.connect(context=context)


def reassigned(other):
    client = Client()
    context = ssl.create_default_context()
    pair = (other, None)
    pair = (context, None)
    client.connect(pair)  # Noncompliant {{default(-) min=- max=-}}
    args = [context, None]
    args[0] = other
    client.connect(args)  # Noncompliant {{no object}}
    items = [context, None]
    alias = items
    alias.reverse()
    client.connect(items)  # Noncompliant {{no object}}
    parts = [context, None]
    parts[:] = []
    client.connect(parts)  # Noncompliant {{no object}}
    context2: ssl.SSLContext = ssl.create_default_context()
    context2 = ssl.create_default_context()
    client.connect((context2, None))  # Noncompliant {{default(-) min=- max=-}}
    client.connect(context=context2)  # Noncompliant {{default(-) min=- max=-}}


def uncertain(other, enabled, contexts):
    client = Client()
    ctx = ssl.create_default_context()
    client.connect(context=ctx)  # Noncompliant {{default(-) min=- max=-}}
    if enabled:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    client.connect(context=ctx)  # Noncompliant {{no object}}

    ctx = ssl.create_default_context()
    for item in contexts:
        client.connect(context=ctx)  # Noncompliant {{no object}}
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    client.connect(context=ctx)  # Noncompliant {{no object}}

    ctx = ssl.create_default_context()
    ctx = other
    client.connect(context=ctx)  # Noncompliant {{no object}}
    ctx = ssl.create_default_context()
    del ctx
    client.connect(context=ctx)  # Noncompliant {{no object}}
    ctx = ssl.create_default_context()
    ctx, host = other
    client.connect(context=ctx)  # Noncompliant {{no object}}

    first = second
    second = first
    client.connect(context=second)  # Noncompliant {{no object}}
