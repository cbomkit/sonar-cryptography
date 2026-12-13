# Sonar Cryptography Plugin (CBOMkit-hyperion)

[![License](https://img.shields.io/github/license/cbomkit/sonar-cryptography.svg?)](https://opensource.org/licenses/Apache-2.0) <!--- long-description-skip-begin -->
[![Current Release](https://img.shields.io/github/release/cbomkit/sonar-cryptography.svg?logo=IBM)](https://github.com/cbomkit/sonar-cryptography/releases)


This repository contains a SonarQube Plugin that detects cryptographic assets
in source code and generates [CBOM](https://cyclonedx.org/capabilities/cbom/).
It is part of **the [CBOMKit](https://github.com/cbomkit) toolset**.

> [!IMPORTANT]
> **Review NIST P-256 use.** Reports of a break in NIST P-256 remain publicly unverified
> as of December 8, 2026. Chrome plans to stop trusting ECDSA P-256 certificate authority
> keys starting March 15, 2027.
> [Chrome announcement](https://blog.google/security/keeping-https-connections-safe-in-chrome/)
>
> The plugin can flag P-256 use in your source code to help you plan a post-quantum migration.
> [Enable the NIST P-256 review rule](#review-nist-p256).

## Table of Contents

- [Version compatibility](#version-compatibility)
- [Language and behavior support](#language-and-behavior-support)
- [Installation](#installation)
- [Using](#using)
- [Example Output](#example-output)
- [Build](#build)
- [Help and troubleshooting](#help-and-troubleshooting)
- [Contribution Guidelines](#contribution-guidelines)
- [License](#license)

## Version compatibility

| Plugin Version  | SonarQube Version              |
|-----------------|--------------------------------|
| 1.8.0           | SonarQube 26.1 and up          |
| 1.3.7 to 1.7.x  | SonarQube 9.9 (LTS) and up     |
| 1.3.2 and 1.3.6 | SonarQube 9.8 (LTS) up to 10.8 | 
| 1.2.0 to 1.3.1  | SonarQube 9.8 (LTS) up to 10.4 |      


## Language and behavior support

### Supported languages and libraries

| Language | Cryptographic Library                                                                         | Coverage         |
|----------|-----------------------------------------------------------------------------------------------|------------------|
| `java`   | [JCA](https://docs.oracle.com/javase/8/docs/technotes/guides/security/crypto/CryptoSpec.html) | 100%             |
|          | [BouncyCastle](https://github.com/bcgit/bc-java) *light-weight API* (`bcprov`)                | Partial[^1]      |
|          | [BouncyCastle](https://github.com/bcgit/bc-java) PKIX, CMS, OpenPGP and TLS APIs (`bcpkix`, `bcpg`, `bctls`) | Not covered[^bc-other] |
| `python` | [pyca/cryptography](https://cryptography.io/en/latest/)                                       | 100%             |
| `go`     | [crypto](https://pkg.go.dev/crypto) (*standard library*)                                      | 100%[^2]         |
|          | [golang.org/x/crypto](https://pkg.go.dev/golang.org/x/crypto)                                 | Partial[^3]      |
| `csharp` | [System.Security.Cryptography](https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography) | In development[^4] |

[^1]: Covers the *light-weight API* in `org.bouncycastle.crypto` and `org.bouncycastle.pqc.crypto`, as described in [this specification](https://javadoc.io/static/org.bouncycastle/bctls-jdk14/1.80/specifications.html): block, stream and asymmetric ciphers, AEAD modes, paddings, key wrapping, digests, MACs, signers, key derivation, PBE, the scrypt, bcrypt and Argon2 password hashes, key agreement including `X25519Agreement` and `X448Agreement`, and key encapsulation, including post-quantum algorithms such as ML-DSA, ML-KEM, SLH-DSA, MAYO, SNOVA and the X-Wing hybrid KEM. Key-pair generators are detected for every algorithm the plugin models, with the key size or post-quantum parameter set their `init` call states. The copies Bouncy Castle 1.84 to 1.86 added under `org.bouncycastle.crypto` (ML-DSA, ML-KEM, SLH-DSA, Classic McEliece, FrodoKEM, LMS, HSS, XMSS and XMSS^MT), and the classes 1.84 to 1.86 moved under `org.bouncycastle.pqc.legacy` (BIKE, Dilithium, Picnic, Rainbow and SPHINCS+), are matched as well. Argon2 is reported at `Argon2Parameters.Builder`, where the variant is chosen; its memory, iteration and parallelism settings are not yet captured. Measured against bcprov 1.81, 312 of the 335 public algorithm classes are detected. Known gaps include Ascon and the other NIST lightweight-cryptography finalists (GIFT-COFB, ISAP, Romulus), the SAKKE KEM and ECCSI signer, `XDHUnifiedAgreement`, `RFC3211WrapEngine`, the DES and Poly1305 key generators, and the `DigestRandomGenerator` and `VMPCRandomGenerator` random generators; and, added in later releases, BLS, SM9, BIP-340, XChaCha20 and the newer post-quantum signature and KEM candidates (AIMer, FAEST, HAETAE, MQOM, QR-UOV, SDitH, SQIsign, UOV, NTRU+, SMAUG-T). Bouncy Castle used as a JCA provider, such as `Signature.getInstance("SHA256withRSA", "BC")`, is covered by the JCA row.
[^bc-other]: These separate Bouncy Castle jars provide certificates and CMS/PKCS#7 signing and encryption (`org.bouncycastle.operator`, `org.bouncycastle.cms`, `org.bouncycastle.cert`), OpenPGP (`org.bouncycastle.openpgp`), and TLS (`org.bouncycastle.tls`). Calls such as `new JcaContentSignerBuilder("SHA256withRSA")` produce no assets, even though the library calls JCA internally, because the plugin analyzes your source code and not the code inside libraries. See [#599](https://github.com/cbomkit/sonar-cryptography/issues/599).
[^2]: All packages under [`crypto`](https://pkg.go.dev/crypto@go1.25.6#section-directories) are covered except `crypto/x509`
[^3]: Covers `golang.org/x/crypto/hkdf`, `golang.org/x/crypto/pbkdf2`, and `golang.org/x/crypto/sha3`
[^4]: C# support uses a custom ANTLR grammar (targeting up to C# 13; published from [github.com/fynnth/cbomkit-csharp-parser](https://github.com/fynnth/cbomkit-csharp-parser)) to parse source files directly. Detection rules cover 95 of the 97 algorithm-bearing classes of `System.Security.Cryptography`; the two exceptions, `CryptoStream` and `PemEncoding`, name no algorithm of their own. **Not yet meant for production usage!** Beyond the algorithm, the rules capture the parameters that decide whether a component is sound: key sizes, elliptic curves, PBKDF2 and HKDF iteration counts, salt and derived-key lengths, signature digests, RSA signature and OAEP paddings including the OAEP digest, AEAD nonce and tag lengths, cipher modes and paddings, and post-quantum parameter sets. Parameters are matched by their .NET names and declared types rather than by argument position, so a value is placed correctly across overloads that reorder it and across keyword arguments written out of order. The engine resolves a value when it is syntactically certain: literals, locals with a single assignment, `const`s, class fields the class never reassigns, `new byte[n]` and `stackalloc byte[n]` lengths, simple arithmetic, and — file-wide — a parameter whose callers all pass the same value and a call to a local method with a single return value. Object initializers, alias variables, chained calls and expression-bodied members are understood; control flow inside a method (`if`/`for`/`while`/`using`/`try`/`lock`/`fixed`/`switch`) does not interrupt variable tracking; and code inside a `#if` region is analysed, in every branch where that is valid C# and otherwise in the first branch of each chain, since a bill of materials should list the cryptography a build configuration can reach without losing the file when a conditional splits a single construct. The static one-shot helpers `HashData` and `TryHashData` are detected in their own right, because they have no creation call for an algorithm to be attached to. A creation that is not a statement of its own is a call site too: a field or auto-property initializer, one handed straight to another constructor or method, and object- and collection-initializer values. A key taken from an X.509 certificate is recorded as private or public key material — in both the extension-method and the static spelling of those accessors — so a CBOM reader can tell a key whose length only the certificate knows from one the engine failed to resolve. The neighbouring namespaces whose calls state an algorithm are covered too: certificate requests, signature generators and thumbprints (`X509Certificates`); PFX integrity MACs and RFC 3161 timestamp requests (`Pkcs`); the digest, signature and encryption URIs of XML Signature and XML Encryption (`Xml`); and `CoseSigner` (`Cose`). The `PbeParameters` that protect an exported key or certificate are detected with their cipher, hash and iteration count. **Known limitations:** nothing resolves across file boundaries; there is no semantic type checker, so two overloads that share an arity and differ only in a parameter type this engine cannot tell apart are not separated; and values that depend on evaluating control flow (a ternary with differing branches, an element access, a `switch` expression) are deliberately left unresolved rather than guessed. Having no value is not the same as containing nothing, though: the creations written in a ternary or `switch` expression arm, in a collection expression (including under the spread operator) and in a lambda's expression body are reported as the call sites they are, since whichever branch runs, the code constructs what the arm says it does. The factory-delegate idiom `symmetricAlgorithmFactory: () => Aes.Create()` is covered for that reason, and so is the initializer of a target-typed `new()`, which names no type to report but is where such code often puts the algorithm.

<details>
<summary>How to support a new language or library</summary>

> [!NOTE]
> The plugin is designed in a modular way so that it can be extended to support additional languages and recognition rules to support more libraries.
> - To add support for another language or cryptography library, see [*Extending the Sonar Cryptography Plugin to add support for another language or cryptography library*](./docs/LANGUAGE_SUPPORT.md)
> - If you just want to know more about the syntax for writing new detection rules, see [*Writing new detection rules for the Sonar Cryptography Plugin*](./docs/DETECTION_RULE_STRUCTURE.md)

</details>

### Security behavior coverage

Experimental CBOM annotations use the draft CycloneDX threat-modeling taxonomy to describe how the
scanned application uses cryptography.

CycloneDX explains the behavior model and its use cases in the
[Describing Behavior guide](https://github.com/CycloneDX/guides/blob/main/Design-Assurance/en/0x22-Describing-Behavior.md)
and the [CycloneDX 2.0 announcement](https://cyclonedx.org/news/cyclonedx-v2.0-coming-soon/).

<details>
<summary>Behavior coverage by CycloneDX identifier</summary>

| Behavior (under `security:cryptography`) | Status | Example evidence |
| --- | --- | --- |
| `authenticates` | Supported | Recognized authentication API use in `java`, such as JWT verification or a mutual TLS check |
| `checksRevocation` | To do | |
| `decryptsData` | Supported | Decryption operation or detected cipher |
| `decryptsDataAtRest` | To do | |
| `decryptsDataInTransit` | To do | |
| `decryptsDisk` | To do | |
| `decryptsSecret` | To do | |
| `destroysKey` | To do | |
| `encryptsData` | Supported | Encryption operation or detected cipher |
| `encryptsDataAtRest` | To do | |
| `encryptsDataInTransit` | To do | |
| `encryptsDisk` | To do | |
| `encryptsSecret` | To do | |
| `ensuresAccountability` | To do | |
| `ensuresConfidentiality` | Supported | Encryption, decryption, or key encapsulation operation |
| `ensuresIntegrity` | Supported | Message digest, MAC, or signature verification |
| `ensuresNonRepudiation` | Supported | Signing operation or detected signature algorithm |
| `exchangesKey` | Supported | Key agreement or key encapsulation |
| `generatesKey` | Supported | Key generation or generic key derivation |
| `generatesRandomValue` | Supported | Cryptographic random number generator |
| `hashesData` | Supported | Message digest or digest operation |
| `hashesPassword` | Supported | Password-based key derivation |
| `identifies` | To do | |
| `issuesCertificate` | To do | |
| `preservesPrivacy` | To do | |
| `presentsClientCertificate` | To do | |
| `presentsServerCertificate` | To do | |
| `retrievesKey` | To do | |
| `revokesCertificate` | To do | |
| `rotatesKey` | To do | |
| `signsCode` | To do | |
| `signsData` | Supported | Signing operation or detected signature algorithm |
| `signsDocument` | To do | |
| `storesKey` | To do | |
| `usesIdentity` | Supported | Principal lookup or mutual TLS identity check in `java` |
| `validatesCertificate` | To do | |
| `validatesToken` | Supported | JWT verification or OAuth token introspection in `java` |
| `verifiesCodeSignature` | To do | |
| `verifiesDataSignature` | To do | |
| `verifiesDocumentSignature` | To do | |
| `verifiesHash` | To do | |
| `verifiesSignature` | Supported | Verification operation or detected signature algorithm |
| `wrapsKey` | Supported | Key wrapping, unwrapping, or detected key wrap algorithm |

</details>

See [Configuration](#configuration) to enable annotations and the [behavior annotations specification](docs/spec/crypto-behavior-taxonomy.md) for the full mapping.

## Installation

> [!NOTE] 
> To run the plugin, you need a running SonarQube instance with one of the supported 
> versions. If you don't have one but want to try the plugin, you can use the
> included Docker Compose to set up a development environment. See 
> [here](CONTRIBUTING.md#build) for instructions.

Copy the plugin (the JAR file from the [latest releases](https://github.com/cbomkit/sonar-cryptography/releases))
to `$SONARQUBE_HOME/extensions/plugins` and restart 
SonarQube ([more](https://docs.sonarqube.org/latest/setup-and-upgrade/install-a-plugin/)).

## Using

The plugin provides new rules regarding the use of cryptography for the languages included in its build.
The default JAR provides the **Sonar Cryptography** rule repositories for Java
(`sonar-java-crypto`), Python (`sonar-python-crypto`), and C# (`sonar-cs-crypto`).
A build with Go support includes the `sonar-go-crypto` repository.

### Add Cryptography Rules to your Quality Profile

In SonarQube, enable the rules you want to run in each language's active quality profile.

| Rule | Languages | Result |
| --- | --- | --- |
| Cryptographic Inventory (CBOM) | `java`, `python`, `csharp`, `go` | Writes detected cryptographic assets to a CycloneDX `cbom.json` in the scan directory. |
| <a name="review-nist-p256"></a>Review NIST P-256 use for post-quantum migration | `java`, `python`, `csharp`, `go` | Raises issues for uses of P-256 (`secp256r1` or `prime256v1`). |
| Do not use MD5 for cryptographic purposes like hashing | `java`, `python` | Raises issues for cryptographic uses of MD5. |

### Scan Source Code

Now you can follow the [SonarQube documentation](https://docs.sonarqube.org/latest/analyzing-source-code/overview/) 
to start your first scan.

### Configuration

| Property                   | Default | Scope   | Description                                                                   |
|----------------------------|---------|---------|-------------------------------------------------------------------------------|
| `sonar.cryptoScanner.cbom` | `cbom`  | Project | Filename (without extension) of the generated CBOM, written as `<name>.json`. |
| `sonar.cryptoScanner.behaviors` | `false` | Global / Project | Enable **Behaviors (experimental)**: security behavior annotations in the generated CBOM. |
| `sonar.cryptoScanner.libraries` | (empty) | Project | Library releases the project uses, as `library@version`, comma separated, e.g. `bcprov@1.81`. Only the library rules for these releases run, plus the platform rules. |

These properties can be set in the SonarQube UI under *Project Settings → General*, or passed to the
scanner directly:

```bash
sonar-scanner -Dsonar.cryptoScanner.cbom=my-cbom
```

To opt in to experimental behavior annotations, enable *Behaviors (experimental)* in SonarQube's
global or project settings, or set `sonar.cryptoScanner.behaviors=true` in `sonar-project.properties`
or as a scanner argument:

```bash
sonar-scanner -Dsonar.cryptoScanner.behaviors=true
```

With the setting unset or `false`, the CBOM contains the crypto inventory without the
`cbomkit:behaviors` property.

### Library releases

Some rules only apply to certain releases of a library (e.g. Bouncy Castle moved its
post-quantum classes between packages). Set the releases your project uses to run only the
matching library rules, plus the platform rules (e.g. JCA); unset, every rule runs. Platform
rules run unless their platform is listed with a release they do not apply to:

```bash
sonar-scanner -Dsonar.cryptoScanner.libraries=bcprov@1.81
```

Use `library@version`, comma separated for several. Findings of library rules record the library
and the rule's range on the component as a `cbomkit:library` property in Maven range notation, e.g.
`bcprov@[1.84,)`, or `bcprov@*` for a rule that applies to every release. If a platform rule found
the component too, it also lists `*`.

<details>
<summary>Library ids</summary>

| Language | Library | Id |
| --- | --- | --- |
| Java | Bouncy Castle provider (all `bcprov-*` variants) | `bcprov` |
| Java | dcm4che | `dcm4che` |
| Java | Spring Security | `spring-security` |
| Java | pac4j | `pac4j` |
| Java | Auth0 java-jwt | `java-jwt` |
| Java | JJWT | `jjwt` |
| Java | Nimbus JOSE + JWT | `nimbus-jose-jwt` |
| Java | Nimbus OAuth 2.0 / OpenID Connect SDK | `oauth2-oidc-sdk` |
| Java | OpenSAML | `opensaml` |
| Python | pyca/cryptography | `cryptography` |
| Go | golang.org/x/crypto | `golang.org/x/crypto` |
| C# | fo-dicom | `fo-dicom` |
| C# | MailKit | `mailkit` |
| C# | Npgsql (its rule also matches MySqlConnector's `SslMode`) | `npgsql` |
| C# | OpenSSL through P/Invoke | `openssl` |

Platforms, whose rules run unless listed with a release they do not apply to:

| Language | Platform | Id | Release to list |
| --- | --- | --- | --- |
| Java | JDK (JCA, JSSE, `SecureRandom`) | `jdk` | |
| Java | Jakarta / Java EE Servlet API | `servlet` | |
| Java | Jakarta / Java EE RESTful Web Services (JAX-RS) | `jax-rs` | |
| Go | Go standard library | `go` | the `go` directive in `go.mod`, e.g. `go@1.24` |
| C# | .NET base class library | `dotnet` | the target framework's version, e.g. `dotnet@8` for `net8.0` |
| C# | .NET Framework only APIs (RIPEMD-160, the CNG hashes, `MACTripleDES`, `ProtectedMemory`) | `dotnet-framework` | |
| C# | Windows (Schannel through SSPI) | `windows` | |

Some Go and .NET rules apply only from the release that added their API: `go@1.22` skips the Go
1.24 rules for ML-KEM, the standard library's HKDF, PBKDF2 and SHA-3, and
`cipher.NewGCMWithRandomNonce`; `dotnet@7` skips the .NET 8 rules for SHA-3, HMAC-SHA3 and
SP 800-108, `dotnet@8` the .NET 9 KMAC rules, and `dotnet@9` the .NET 10 `ExportPkcs12` rule. Rules
for APIs that also ship as a NuGet package for earlier targets (ML-KEM, ML-DSA, SLH-DSA, X25519,
COSE, PKCS, XML signing and DPAPI) run for every release. A `dotnet` release does not select the
`dotnet-framework` rules: list `dotnet-framework` too, or nothing, to keep them for a project that
also targets .NET Framework.

</details>

### Visualizing your CBOM

Once you have scanned your source code with the plugin, and obtained a `cbom.json` file, you can use [CBOMkit](https://github.com/cbomkit/cbomkit) service to know more about it.
It provides you with general insights about the cryptography used in your source code and its compliance with post-quantum safety.
It also allows you to explore precisely each cryptography asset and its detailed specification, and displays where it appears in your code.

## Example Output

The plugin generates a `cbom.json` file in [CycloneDX CBOM format](https://cyclonedx.org/capabilities/cbom/). Here's an example showing detected cryptographic assets:

```json
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.6",
  "version": 1,
  "metadata": {
    "timestamp": "2026-01-20T10:58:39Z",
    "tools": {
      "services": [
        {
          "name": "CBOMkit",
          "provider": { "name": "PQCA" }
        }
      ]
    }
  },
  "components": [
    {
      "name": "SHA256",
      "type": "cryptographic-asset",
      "bom-ref": "0f4f522b-ef99-43b7-9f98-6e83b3b233ca",
      "evidence": {
        "occurrences": [
          {
            "line": 51,
            "location": "src/main/java/com/example/EncryptionConfig.java",
            "additionalContext": "java.security.MessageDigest#getInstance"
          }
        ]
      },
      "cryptoProperties": {
        "oid": "2.16.840.1.101.3.4.2.1",
        "assetType": "algorithm",
        "algorithmProperties": {
          "primitive": "hash",
          "cryptoFunctions": ["digest"],
          "parameterSetIdentifier": "256"
        }
      }
    },
    {
      "name": "AES128-GCM",
      "type": "cryptographic-asset",
      "bom-ref": "e006c3f1-912a-4de5-8399-79bf0f350cb9",
      "evidence": {
        "occurrences": [
          {
            "line": 29,
            "location": "src/main/java/com/example/aes/AESGCM.java",
            "additionalContext": "javax.crypto.Cipher#getInstance"
          }
        ]
      },
      "cryptoProperties": {
        "oid": "2.16.840.1.101.3.4.1",
        "assetType": "algorithm",
        "algorithmProperties": {
          "mode": "gcm",
          "primitive": "ae",
          "cryptoFunctions": ["decrypt"],
          "parameterSetIdentifier": "128"
        }
      }
    },
    {
      "name": "RSA-OAEP",
      "type": "cryptographic-asset",
      "bom-ref": "ff238e09-dd3d-44c4-ad49-34350f1d9cc7",
      "cryptoProperties": {
        "oid": "1.2.840.113549.1.1.7",
        "assetType": "algorithm",
        "algorithmProperties": {
          "mode": "ecb",
          "padding": "oaep",
          "primitive": "pke",
          "parameterSetIdentifier": "2048"
        }
      }
    }
  ],
  "dependencies": [
    {
      "ref": "secret-key-ref",
      "dependsOn": ["AES128-ref"]
    }
  ]
}
```

The CBOM includes:
- **Algorithms**: Hash functions, ciphers, key exchange mechanisms with their parameters
- **Keys and secrets**: Private keys, secret keys, and other cryptographic materials
- **Evidence**: Source file locations where each asset was detected
- **Dependencies**: Relationships between cryptographic assets (e.g., a secret key depending on an algorithm)

## Build

Run Maven with JDK 21 or newer. Use `mvn -version` to check which JDK Maven is using.

```bash
# Build with tests
mvn clean package

# Build without tests (faster)
mvn clean package -DskipTests

# Build specific module
mvn clean package -pl java

# Format code (Google Java Format, AOSP style)
mvn spotless:apply

# Check formatting
mvn spotless:check
```

The default build includes Java, Python, and C#. To choose the languages or
include Go, activate `assemble` with one or more of the `java`, `python`,
`csharp`, and `go` profiles.[^analyzer-licensing] This command builds a JAR for Go and C#.

```bash
mvn clean package -Passemble,go,csharp
```

Find the JAR in `sonar-cryptography-plugin/target/`. Custom builds append the
language IDs in alphabetical order, so this build produces
`sonar-cryptography-plugin-<version>-csharp-go.jar`. Install one plugin JAR per
SonarQube instance.

[^analyzer-licensing]: We introduced these build profiles because SonarSource moved its analyzers from LGPLv3 to the Sonar Source-Available License v1.0 (SSAL). The plugin uses the Java and Python analyzers installed in SonarQube, and SonarGo is bundled only when the `go` profile is selected. See [SonarSource's licensing announcement](https://www.sonarsource.com/blog/better-free-sonarqube-experience/) and the [License section](#license).

## Help and troubleshooting

If you encounter difficulties or unexpected results while installing the plugin with SonarQube, or when trying to scan a repository, please check out our guide [*Testing your configuration and troubleshooting*](docs/TROUBLESHOOTING.md) to run our plugin with step-by-step instructions.

To measure the plugin's runtime performance and heap usage — including a full end-to-end scan of a large project (Keycloak) — see [*Performance & Heap Testing*](docs/PERFORMANCE_TESTING.md).

## Contribution Guidelines

If you'd like to contribute to Sonar Cryptography Plugin, please take a look at our
[contribution guidelines](CONTRIBUTING.md). By participating, you are expected to uphold our [code of conduct](CODE_OF_CONDUCT.md).

We use [GitHub issues](https://github.com/cbomkit/sonar-cryptography/issues) for tracking requests and bugs. For questions
start a discussion using [GitHub Discussions](https://github.com/cbomkit/sonar-cryptography/discussions).

## License

The independently authored code in this repository is licensed under the
[Apache License 2.0](LICENSE.txt). Builds with the `go` profile bundle sonar-go under the
[Sonar Source-Available License v1.0](https://www.sonarsource.com/license/ssal-1-0-0/),
subject to its individual-file licence notices. These JARs include
`META-INF/THIRD-PARTY-NOTICES.txt`, the analyzer's original legal files under
`META-INF/third-party/analyzers/`, and its matching Maven source JAR under
`META-INF/third-party/analyzer-sources/`. A pinned public SonarGo source ZIP in
the same directory contains source code and build scripts for the native
`sonar-go-to-slang` converter and the analyzer's shaded Java modules. The
converter executables come from the SonarGo dependency. The notices record the
Maven and native build revisions, the public source snapshot, and how the
sources were matched to the published binaries.

These packaging materials do not establish that every use is permitted by SSAL.
The permitted-purpose restrictions and the provenance and licence notices of
any adapted implementation code still require review before release.
