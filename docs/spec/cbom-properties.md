# CBOM properties

In CycloneDX 1.6 and 1.7, a component's `properties` array holds string name/value pairs.
Use it for facts about the asset that have no dedicated CycloneDX field.

| Name | Where | Meaning |
| --- | --- | --- |
| `cbomkit:rootPrograms` | Certificate | One root program that includes the certificate, e.g. `Mozilla`. The caller checks membership and supplies one value per program. An absent property says nothing about trust. |
| `cbomkit:library` | Cryptographic asset | [Library and release range](../../README.md#library-releases) of a matching rule, e.g. `bcprov@[1.84,)`. The CycloneDX writer derives this property exclusively from detection locations and ignores caller-supplied values for this name. |
| `cbomkit:behaviors` | `metadata.component` | JSON string containing the application's [inferred behaviors](crypto-behavior-taxonomy.md#4-output-contract), when enabled and observed. |
| `pkic:profile:subjectType` | `metadata.component` | `product` when the caller identifies the scanned software by package URL. |

## Adding properties

Call `IAsset.addProperty` before adding the asset to the report. For example:

```java
certificate.addProperty("cbomkit:rootPrograms", "Mozilla");
certificate.addProperty("cbomkit:rootPrograms", "Apple");
publicKey.addProperty("example:key:source", "reference");
```

The certificate reports both memberships. The key reports its own source.
`deepCopy()` retains the properties. When occurrences merge, the component lists each
distinct `(name, value)` pair once, in first-seen order.

Properties appear only on the asset's own component. CycloneDX 1.6 and 1.7 list cipher
suites inside protocols, so suite properties stay in the model and are omitted from the report.

Use a namespace followed by a colon and a name, following the
[CycloneDX property taxonomy](https://github.com/CycloneDX/cyclonedx-property-taxonomy).
Each colon-separated segment must be nonblank and may contain ASCII letters, digits,
spaces, hyphens and underscores. `addProperty` rejects unqualified names.

For a fact about just one occurrence, use `location.withAdditionalContext("JKS trustedCertEntry: root")`.
This copies the `DetectionLocation` and replaces its keywords with the label. The first
keyword appears as `additionalContext` on the occurrence, even when the same certificate
also appears in a PEM file.
