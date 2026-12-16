import ssl as s
from transport import Client
from other import TLSVersion as OtherVersion


def writes(override):
    client = Client()
    ctx = s.create_default_context()
    ctx.minimum_version = ctx.maximum_version = s.TLSVersion.TLSv1_2
    if override:
        ctx.verify_mode = s.CERT_REQUIRED
    client.connect(context=ctx)  # Noncompliant {{default(-) min=ssl.TLSVersion.TLSv1_2 max=ssl.TLSVersion.TLSv1_2}}
    if override:
        ctx.maximum_version = s.TLSVersion.TLSv1_3
    client.connect(context=ctx)  # Noncompliant {{default(-) min=ssl.TLSVersion.TLSv1_2 max=-}}
    ctx.minimum_version = s.TLSVersion.TLSv1_3
    client.connect(context=ctx)  # Noncompliant {{default(-) min=- max=-}}


def aliases(other, override):
    client = Client()
    ctx = s.create_default_context()
    ctx.minimum_version = ctx.maximum_version = s.TLSVersion.TLSv1_2
    alias = ctx
    alias.maximum_version = s.TLSVersion.TLSv1_3
    client.connect((ctx, None))  # Noncompliant {{default(-) min=ssl.TLSVersion.TLSv1_2 max=-}}
    maybe = ctx if override else other
    maybe.minimum_version = s.TLSVersion.TLSv1_3
    client.connect(context=ctx)  # Noncompliant {{default(-) min=- max=-}}


def unresolved(version):
    ctx = s.create_default_context()
    ctx.minimum_version = version
    ctx.maximum_version = OtherVersion.TLSv1_3
    Client().connect((ctx, None))  # Noncompliant {{default(-) min=- max=other.TLSVersion.TLSv1_3}}


def rebound_alias(other):
    ctx = s.create_default_context()
    ctx.minimum_version = ctx.maximum_version = s.TLSVersion.TLSv1_2
    alias = other
    alias = ctx
    alias.minimum_version = s.TLSVersion.TLSv1_3
    Client().connect(context=ctx)  # Noncompliant {{default(-) min=- max=ssl.TLSVersion.TLSv1_2}}
    del ctx.maximum_version
    Client().connect(context=ctx)  # Noncompliant {{default(-) min=- max=-}}


def separate_aliases(other):
    ctx = s.create_default_context()
    alias = other
    alias = ctx
    alias.minimum_version = s.TLSVersion.TLSv1_2
    alias = s.create_default_context()
    alias.minimum_version = s.TLSVersion.TLSv1_3
    Client().connect(context=ctx)  # Noncompliant {{default(-) min=ssl.TLSVersion.TLSv1_2 max=-}}
    Client().connect(context=alias)  # Noncompliant {{default(-) min=ssl.TLSVersion.TLSv1_3 max=-}}


def conditional_alias(other, enabled):
    ctx = s.create_default_context()
    ctx.minimum_version = ctx.maximum_version = s.TLSVersion.TLSv1_2
    alias = ctx
    if enabled:
        alias = other
    alias.minimum_version = s.TLSVersion.TLSv1_3
    Client().connect(context=ctx)  # Noncompliant {{default(-) min=- max=ssl.TLSVersion.TLSv1_2}}
