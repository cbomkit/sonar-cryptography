# ADR — Report signatures, digests, tokens and other cryptographic material

**Status** — Proposed

Issue: [#822](https://github.com/cbomkit/sonar-cryptography/issues/822)

## Why add material nodes?

File scanners such as the CBOMkit CLI decode cryptographic material that is
neither a key nor a credential. A CMS `SignedData` holds one `SignerInfo` per
signer. Each has a digest algorithm, a signature algorithm, a signer identifier
and possibly an RFC 3161 time-stamp token, which has its own signer. A caller
can report the algorithms, but can't say that they belong to a particular
signature or which certificate identifies its signer.
[cbomkit/cbomkit#431](https://github.com/cbomkit/cbomkit/issues/431)

CycloneDX 1.6 and 1.7 define 19 types of `related-crypto-material`. The writer
already reports keys, credentials and several algorithm parameters as material.
Eight types have no node: `signature`, `digest`, `token`, `ciphertext`,
`shared-secret`, `additional-data`, `other` and `unknown`.

## What does the model add?

Use `com.ibm.mapper.model.ICryptographyMaterial` to find occurrences of cryptographic
material across the model. This marker extends `ILocatedNode`. `Key` and its
subclasses, `Credential` and the new material classes implement it. Keys keep
their `IAsset` properties. `Credential` stays a `Property` that records only
the credential type and location. Algorithm parameters such as `SaltLength`
remain outside the interface, even when the writer emits a material component
for them.

Give each new kind its own final class in `com.ibm.mapper.model.material`.
Start with `SignatureMaterial`, `DigestMaterial` and `TokenMaterial` for CMS
and RFC 3161. They extend `AbstractCryptographyMaterial`, which implements `IAsset`
and `ICryptographyMaterial`. The base class owns the common fields, child map,
references and copying logic.

Follow `Key` and `PublicKey`: `getKind()` returns the concrete material class
and `is(kind)` checks exact equality. For a signature made with ECDSA:

```java
boolean material = signature instanceof ICryptographyMaterial;  // true
signature.is(ICryptographyMaterial.class);                      // false
signature.is(SignatureMaterial.class);                          // true
signature.is(Signature.class);                                  // false
signature.hasChildOfType(Signature.class).orElseThrow();        // the ECDSA algorithm
```

`Signature` already denotes the algorithm primitive. The `Material` suffix also
distinguishes a digest from the `functionality.Digest` operation and a salt
from the `SaltLength` parameter.

`CBOMOutputFile` handles the new kinds with one
`instanceof AbstractCryptographyMaterial` branch. Keys and credentials keep their
existing registration and merging rules.
The related-material builder maps each class to its CycloneDX type.
All new kinds share component naming, registration, evidence, merging and link
resolution. Adding a kind requires a class in `mapper` and a mapping in `output`:
list the class and its builder in the `permits` clauses of
`AbstractCryptographyMaterial` and `AbstractCryptographyMaterialBuilder`, and the
switches without a `default` branch fail to compile until the kind has a name in
`asString()`, a type in `RelatedCryptoMaterialComponentBuilder` and its
references in `CBOMOutputFile.addMaterialReferences`. A new reference target type
also needs a case in `ComponentRegistry.ComponentId.of`, and a new role needs a
`ReferenceType` in `output`.

### Example: a CMS signer

```java
// A signature and its digest can share an identifier because their kinds differ.
String signerInfoId = sha256Hex(signerInfo.getEncoded(ASN1Encoding.DER));
var digest = DigestMaterial.builder(location)
        .identity(signerInfoId)
        .algorithm(sha512)
        .build();
var signature = SignatureMaterial.builder(location)
        .identity(signerInfoId)
        .format("CMS")
        .algorithm(ecdsaWithSha512)
        .build();
signature.addDigest(digest);
signature.addSigner(certificate);
output.add(List.of(certificate, digest, signature));
```

| Field | Meaning |
| --- | --- |
| kind | The concrete class determines `relatedCryptoMaterialProperties.type`, e.g. `SignatureMaterial` maps to `signature`. |
| location | Required. Where this occurrence was found, written as its evidence. |
| identity | Optional, supplied by the caller. Equal identities of the same type group occurrences into one component named `<type>@id:<identity>`. Without one, the component is named `<type>@<uuid>`. `asString()` returns the same name. |
| algorithm | Optional. The one algorithm that produced the material, and its only child. A signature needs a `Signature` kind or a subtype such as RSA-PSS's `ProbabilisticSignatureScheme`, so create RSA as `new RSA(Signature.class, location)`. A digest needs a `MessageDigest` kind. A token has none, and its builder has no `algorithm` method. `getAlgorithm()` finds the algorithm whatever its kind. |
| size | Optional, in bits. Supply it only when the encoding fixes it, as for a digest. |
| format | Optional label chosen by the scanner, such as `CMS`. Never read from the scanned file. |

Material nodes have no `value` field. The report exposes the identity, format,
occurrence context and custom properties. Keep signature bytes, digest values,
signed content and secrets out of all these fields. Use `IAsset.addProperty`
only for approved facts such as a signer's issuer and serial number when no
scanned certificate matches. `put` accepts only the algorithm, so other nodes
can't be attached and then silently dropped by the writer.

The example groups identical DER encodings of `SignerInfo`. Adding a time stamp
changes its unsigned attributes and therefore the identifier in this example.
Callers that need to group copies across that change must select a stable
identifier. Compute it over a whole encoding: occurrences with equal identities
merge and the component lists all of their references, so a weak identifier
would let unrelated material add its own signer. Never derive it from a secret
or the signed content alone. Omit it when no safe identifier is available.

### References

The concrete classes express which targets are valid for each role. Like
`Certificate.addIssuer` and `getIssuers()`, each role has its own add method and
read-only getter, and the writer chooses the 1.7 type:

| Source | Method | Getter | 1.7 type |
| --- | --- | --- | --- |
| `SignatureMaterial` | `addSigner(Certificate)` or `addSigner(Key)` | `getSigners()` | `signer` |
| `SignatureMaterial` | `addDigest(DigestMaterial)` | `getDigests()` | `digest` |
| `SignatureMaterial` | `addTimestamp(TokenMaterial)` | `getTimestamps()` | `timestamp` |
| `TokenMaterial` | `addMessageImprint(DigestMaterial)` | `getMessageImprints()` | `digest` |
| `TokenMaterial` | `addSignature(SignatureMaterial)` | `getSignatures()` | `signature` |

As with
[certificate issuers](https://github.com/cbomkit/sonar-cryptography/issues/762),
references live outside the child map:

- A node can refer to several assets of the same kind, such as two time-stamp tokens.
  Each getter lists them in the order the caller added them.
- The writer and `deepCopy()` never traverse reference targets, so cycles are safe.
- `deepCopy()` preserves the concrete kind, UUID and identity, copies the
  algorithm and properties, and gives the copy its own collections of references
  to the same targets.
- The caller adds every asset to the report. A reference never adds its target.
  The writer drops a reference to an asset that was never added.

In 1.7, `relatedCryptographicAssets` lists the algorithm first, then the
references grouped in the order of the table above.

A reference resolves to the component its target was merged into. That holds
when the target is added before or after the material, and in another file.
Certificates and other material resolve by component name, such as
`certificate@id:<identity>`. When registering a key, record which `bom-ref`
the registry retained for its UUID. A later copy of a certificate may supply a
fresh subject key that merges into the first key. Both UUIDs must then resolve
to the retained component.

A `signer` link to a certificate says the caller matched the signer identifier
to that certificate. Core does not verify signatures or time stamps.

## What does the report contain?

| Field | 1.6 | 1.7 |
| --- | --- | --- |
| `type`, `size`, `format` | Yes | Yes |
| Algorithm | `algorithmRef` and a dependency | Also `relatedCryptographicAssets` with type `algorithm` |
| References | A dependency on each target | Also `relatedCryptographicAssets` with the role as `type` |
| Properties | Yes | Yes |

Occurrences merge as for other assets. Every occurrence keeps its evidence and
contributes its references. `size`, `format` and `algorithmRef` follow the rule
`ComponentMerger` applies to certificate serial numbers and fingerprints: a later
occurrence can fill a missing value, and a conflict removes it for good.
Dependencies on both algorithms are kept.

For a CMS signature with an RFC 3161 token, the caller adds these components:

| Component | Type | Algorithm | References |
| --- | --- | --- | --- |
| Document signature | `signature` | `ECDSA-SHA-512` | `digest`: content digest, `signer`: signer certificate, `timestamp`: token |
| Content digest | `digest` | `SHA-512` | |
| Time-stamp token | `token` | | `digest`: message imprint, `signature`: token signature |
| Message imprint | `digest` | `SHA-256` | |
| Token signature | `signature` | `ECDSA-SHA-384` | `digest`: token digest, `signer`: time-stamp authority's certificate |
| Token digest | `digest` | `SHA-384` | |

The document signature is written in 1.7 as follows. The references are shortened.

```json
{
  "type": "cryptographic-asset",
  "bom-ref": "signature",
  "name": "signature@id:9b1d…",
  "evidence": { "occurrences": [{ "location": "signed/doc.p7s" }] },
  "cryptoProperties": {
    "assetType": "related-crypto-material",
    "relatedCryptoMaterialProperties": {
      "type": "signature",
      "format": "CMS",
      "algorithmRef": "ecdsa-sha-512",
      "relatedCryptographicAssets": [
        { "type": "algorithm", "ref": "ecdsa-sha-512" },
        { "type": "digest", "ref": "content-digest" },
        { "type": "signer", "ref": "signer-certificate" },
        { "type": "timestamp", "ref": "token" }
      ]
    }
  }
}
```

A certificate-only bundle still reports the certificate and its public key.
It adds no document signature, digest or time-stamp token.

## How do existing callers migrate?

Existing callers keep their nodes and reports. The first release adds the three
CMS material classes. It requires no changes to language rules, translators or
enrichers. Any additions to public builder interfaces have default implementations.

| Existing input | Output and migration |
| --- | --- |
| `Key`, `PublicKey`, `PrivateKey`, `SecretKey` | Keep their UUIDs, key metadata, algorithm and `securedBy` handling. `addSigner` accepts the existing key directly. |
| `Credential` | Keep grouping by credential type, including passwords and API tokens. A time-stamp token uses `TokenMaterial`. |
| `SaltLength`, `PasswordLength`, `InitializationVectorLength`, `NonceLength` | Keep emitting `salt`, `password`, `initialization-vector` and `nonce` with the size in bits, original evidence and parent dependency. Preserve the existing name prefixes `salt@`, `password@`, `iv@` and `nonce@`. |
| `TagLength`, `Seed` | Keep them as parameters. Neither creates a component today. Changing that behavior would affect existing reports. |

### Example: salt

The Java, Go, Python and C# translators already produce `SaltLength`.
`KeyDerivationFunction.getSalt()` reads the child under `SaltLength.class`
and returns `Optional<SaltLength>`. Replacing the child would break that
lookup. A length alone also gives no evidence that a scanner found a particular
salt: `BLAKE2b` adds `SaltLength(128, …)` in its constructor.

```java
var kdf = new PBKDF2(location);
kdf.put(new SaltLength(128, location));
```

In both versions this still produces one `salt@<uuid>` component for the
parameter, with `type: salt`, `size: 128` and a dependency **from PBKDF2 to
the salt**. PBKDF2 consumes the salt, so the salt has no `algorithmRef` to
PBKDF2. Each length occurrence keeps its own component, even when sizes match.

When a scanner needs to identify or reference a decoded salt, introduce
`SaltMaterial`. For that observation the scanner supplies the following child
in place of the direct `SaltLength`:

```java
var salt = SaltMaterial.builder(location).size(128).build();
kdf.put(salt);
```

In that follow-up, reuse `SaltLength` as the optional size child of
`SaltMaterial`. Keep the signature of `getSalt()`: look for the direct
`SaltLength` first, then the length inside `SaltMaterial`. Callers that inspect
the child map directly can find the new asset under `SaltMaterial.class`.
Existing trees keep their original keys.

The writer consumes the nested length as `size` and skips it during traversal.
This yields one `salt` component with the same dependency direction. The
scanner replaces any default length for that input when supplying the asset.
Never infer a salt identity from its size or location. Apply the same rule to
IVs and nonces. Tags and seeds can gain their own material classes when a
scanner finds them.

## Alternatives considered

- **One class with a material type enum.** This saves a class per kind,
  but `INode.is(Class)` and `hasChildOfType(Class)` cannot distinguish enum
  values. A parent that stores children by `getKind()` would give a signature
  and digest the same slot. Concrete kinds preserve the lookup contract.
- **Free-form roles.** `relate("digest", certificate)` would compile. Typed
  methods catch that mistake and make supported relationships discoverable.
- **Algorithms with occurrence context.** Reporting `ECDSA-SHA-512` at
  `doc.p7s` with `additionalContext` naming the signer needs no model change.
  It hides the signer link in text that policies can't follow, and the roles
  merge when the signer and the time-stamp authority use the same algorithm.
- **Post-processing in each caller.** A caller could add components to the
  finished `Bom`. It would have to find the writer's random references by name
  and handle both versions separately.
- **Children instead of references.** Children are keyed by kind, so a second
  token would replace the first. A signature and a token that refer to each
  other would recurse, as [#762](https://github.com/cbomkit/sonar-cryptography/issues/762)
  found for issuer certificates added as children.

## Open questions

- Should `creationDate` hold a token's `genTime` or a `signingTime` attribute?
  Both are claims of the signer. Writing them in a standard field could read as
  verified, so this proposal leaves them out. `id`, `state` and the other dates
  are also left out until a scanner can supply them.
- Is `token` the right type for an RFC 3161 time-stamp token? CycloneDX
  describes a token as "an object encapsulating a security identity". The
  alternative is no token component: the document signature would link to the
  token's signature with role `timestamp`, and that signature to the message
  imprint.

## How can the work be split?

1. This ADR.
2. Add the common base and three concrete kinds in `mapper`, with one writer in
   `output`. Test exact kind checks, child lookup, same identity across different
   kinds, conflicts, absent fields and both schemas. Check the existing salt,
   password, IV, nonce, credential and key reports in both versions.
3. Add typed references. Test the six components above and a certificate-only
   control. Check every dependency, 1.7 role and target, and the absence of
   `value` on new material. Cover multiple tokens, merged occurrences with
   different links, late and merged targets, cycles, `deepCopy()` and dropped
   references.
4. A release, then cbomkit/cbomkit#431 for CMS signers and RFC 3161 tokens.
   [cbomkit/cbomkit#460](https://github.com/cbomkit/cbomkit/issues/460) reuses
   these nodes for JAR, OpenPGP, Authenticode and image signatures.
5. Add other material kinds as scanners need them. For `SaltMaterial`, check
   `getSalt()` with direct, nested and absent lengths. Verify one component per
   salt and separate components for independent salts of the same size.
