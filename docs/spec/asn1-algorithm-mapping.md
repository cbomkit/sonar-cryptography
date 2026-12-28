# ADR — Map decoded ASN.1 algorithm identifiers by field

**Status** — Proposed

## Why use the decoded identifiers?

A file scanner already knows the algorithm OID, the parameters and the field
they came from. Translating them to a provider name can lose information.
For example, Bouncy Castle 1.87 returns the numeric OID for SHA-512/256 and
the same name for RSA-PSS with SHA-256 and SHA-512
([#849](https://github.com/cbomkit/sonar-cryptography/issues/849)).

Adding aliases to the JCA mappers would help with some digests, but a name
alone cannot recover the PSS hash. Accepting a provider's `AlgorithmIdentifier`
in `mapper` would tie callers to that provider and still leave the field's
role unclear.

## What does the scanner supply?

The scanner decodes the container and chooses `Asn1KeyMapper`,
`Asn1CurveMapper`, `Asn1SignatureMapper` or `Asn1DigestMapper`. It passes
dotted OIDs and a `DetectionLocation`. `map` keeps the input OIDs alongside
an optional typed node. An unknown algorithm leaves the node empty. A
known algorithm keeps only the parameters the scanner could resolve.

For a valid PSS parameter sequence, the scanner supplies `hashAlgorithm`,
maps `maskGenAlgorithm` with its own digest and converts `saltLength` from
octets to bits. [RFC 4055 §3.1](https://www.rfc-editor.org/rfc/rfc4055#section-3.1)
defaults omitted fields to SHA-1, MGF1 with SHA-1 and 20 octets, respectively.
An absent or unreadable sequence supplies no defaults.

`RSAssaPSS` reads its children in [CycloneDX registry order](https://cyclonedx.org/registry/cryptography/):
hash, mask generation algorithm, salt length and signing key length. For
example, `RSA-PSS-SHA-256-MGF1-256-3072` has a 32-octet salt. The mask's
digest stays under MGF1. Two signatures that differ only in that nested
digest still share a component name.

For CMS, `mapCms` accepts `rsaEncryption` as a signature identifier. X.509
issuer signatures reject it. The scanner maps the CMS content digest
separately, even when the PSS hash is unknown.

## How do callers migrate?

Existing source scanners keep their JCA mappers. Source and file scans use
the same PSS names, so findings with known parameters may now have more
specific names and form separate components in CycloneDX 1.6 and 1.7.
File scanners can then replace provider name lookups one field at a time,
as shown in the [library examples](../../sonar-cryptography-lib/README.md#decoded-asn1-identifiers).
Adoption in CBOMkit is a separate change.
