# ADR — Report signatures, digests, tokens and other cryptographic material

**Status** — Proposed

Issue: [#822](https://github.com/cbomkit/sonar-cryptography/issues/822)

## Why add a material node?

File scanners such as the CBOMkit CLI decode cryptographic material that is
neither a key nor a credential. A CMS `SignedData` holds one `SignerInfo` per
signer. Each has a digest algorithm, a signature algorithm, a signer identifier
and possibly an RFC 3161 time-stamp token, which has its own signer. The model has
no node for any of these. A caller can add the algorithms, but can't say that
they belong to a signature or which certificate's key made it.
[cbomkit/cbomkit#431](https://github.com/cbomkit/cbomkit/issues/431)

CycloneDX 1.6 and 1.7 define 19 types of `related-crypto-material`. On `main`,
the writer reports keys (`Key`), credentials (`Credential`) and the salt,
password, IV and nonce lengths of an algorithm. `TagLength` hasn't been written
since [#341](https://github.com/cbomkit/sonar-cryptography/pull/341), and `Seed`
never was. Eight types have no node: `signature`, `digest`, `token`,
`ciphertext`, `shared-secret`, `additional-data`, `other` and `unknown`.

The writer fills only `type`, `size` and `format`, plus a public key's `value`
and 1.7 `fingerprint`, and a key's `algorithmRef` and `securedBy`. A material
component links only to algorithms. There is no way to state that a
signature was made by the key in a certain certificate.

The length nodes describe a parameter of an algorithm that code configures. A
signature in a file is an instance with its own evidence and relationships.
Mixing the two would make the parameter nodes carry references they never use.

## What does the model add?

Add `com.ibm.mapper.model.CryptoMaterial`, an `IAsset` for material without a
dedicated node. `CryptoMaterial.Type` has 13 values: `SIGNATURE`, `DIGEST`,
`TOKEN`, `CIPHERTEXT`, `SHARED_SECRET`, `ADDITIONAL_DATA`, `SEED`, `SALT`,
`NONCE`, `INITIALIZATION_VECTOR`, `TAG`, `OTHER` and `UNKNOWN`. Keys keep `Key`
and its subclasses. Credentials and passwords found in files keep `Credential`.
The length nodes keep describing how code configures an algorithm. A salt, nonce,
IV, tag or seed found as a value in a file uses `CryptoMaterial`.

```java
// Components are named per type, so a signature and its digest can share an identity.
String signer = sha256Hex(signerInfo.getEncoded(ASN1Encoding.DER));
var digest = CryptoMaterial.builder(CryptoMaterial.Type.DIGEST, location)
        .identity(signer)
        .algorithm(sha512)
        .build();
var signature = CryptoMaterial.builder(CryptoMaterial.Type.SIGNATURE, location)
        .identity(signer)
        .format("CMS")
        .algorithm(ecdsaWithSha512)
        .build();
signature.relate("digest", digest);
signature.relate("signer", certificate);
output.add(List.of(certificate, digest, signature));
```

| Field | Meaning |
| --- | --- |
| type | Required. Written as `relatedCryptoMaterialProperties.type`. |
| location | Required. Where this occurrence was found, written as its evidence. |
| identity | Optional, supplied by the caller. Equal identities of the same type group occurrences into one component named `<type>@id:<identity>`. Without one, the component is named `<type>@<uuid>`. |
| algorithm | Optional. The one algorithm that produced the material, written as a child like a key's algorithm. A token has none. |
| size | Optional, in bits. Supply it only when the encoding fixes it, as for a digest. |
| format | Optional label chosen by the scanner, such as `CMS`. Never read from the scanned file. |

The node has no `value`. It can't carry signature bytes, digest values, signed
content or secrets. The identity appears in the report. Derive it from the
encoded structure, such as the DER `SignerInfo`, never from a secret or from
the signed content alone, because a hash of low-entropy input lets a reader
confirm a guess. Callers can add facts with `IAsset.addProperty`, for example
the signer's issuer and serial number when no scanned certificate matches.

### References

`relate(String role, …)` has overloads for a `Certificate`, a `Key` and another
`CryptoMaterial`. A role is a lower-camel-case word such as `signer`. Like
certificate issuers ([#762](https://github.com/cbomkit/sonar-cryptography/issues/762)),
references aren't children:

- A node can refer to several assets of the same kind, such as two time-stamp tokens.
- Cycles and self-references don't recurse in the writer or in `deepCopy()`.
- `deepCopy()` keeps the references and the identity.
- The caller adds every asset to the report. A reference never adds its target.
  The writer drops a reference to an asset that was never added.

A reference resolves to the component its target was merged into. That holds
when the target is added before or after the material, and in another file.
Certificates and other material resolve by component name, such as
`certificate@id:<identity>`. A key resolves to the component it was written as,
including a certificate's subject key that merged with an earlier copy of that
certificate.

The caller decides when a reference holds. A `signer` link says the signer
identifier matched that certificate. It doesn't mean the signature verifies.
Core doesn't verify signatures or time stamps.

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

A certificate-only bundle produces no material, so it stays distinguishable.

## What changes for existing users?

The change only adds to the API. No existing node or report changes unless a
caller adds `CryptoMaterial`. Public builder interfaces gain only default
methods, so external implementations still compile. Language rules, translators
and enrichers are unchanged. Keys, credentials and the algorithm length nodes
keep their output. Whether `TagLength` and `Seed` should be written again is a
separate question.

## Alternatives considered

- **One class per type.** `Signature` already names the primitive interface,
  and 13 classes would repeat the same fields and need 13 writer branches.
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
- Should roles be free words or a closed enum? This proposal uses words, as the
  1.7 schema does, and documents `signer`, `digest`, `signature` and `timestamp`.
- Should the salt, nonce, IV, tag and seed types wait until a scanner finds such
  values? Including them now keeps one node per CycloneDX type, but leaves two
  ways to write the same type.

## How can the work be split?

1. This ADR.
2. `CryptoMaterial` in `mapper` with type, identity, size, format and algorithm,
   written by `output` in 1.6 and 1.7. Tests cover merging, conflicts, absent
   fields and schema validation.
3. References to certificates, keys and material, written as dependencies and
   1.7 `relatedCryptographicAssets`. Tests cover late targets, merged targets,
   cycles, `deepCopy()` and dropped references.
4. A release, then cbomkit/cbomkit#431 for CMS signers and RFC 3161 tokens.
   [cbomkit/cbomkit#460](https://github.com/cbomkit/cbomkit/issues/460) reuses
   the node for JAR, OpenPGP, Authenticode and image signatures.
