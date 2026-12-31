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

<a name="supported-languages-and-libraries"></a>

| Language | Library or platform ID | API scope | Releases | Coverage[^coverage] |
| --- | --- | --- | --- | ---: |
| Java | `jdk` | [Java Cryptography Architecture (JCA)](coverage/profiles/jca.json) | 17, 21, 25 | 60.91% |
| | | [TLS configuration (JSSE)](coverage/profiles/ssl.json) | 17, 21, 25 | 93.33% |
| | | [`SecureRandom`](coverage/profiles/random.json) | 17, 21, 25 | 44.44% |
| | `bcprov` | [Lightweight API](coverage/profiles/bc-lightweight.json) | 1.81 to 1.87 | 78.47% |
| | `dcm4che` | [Network TLS](coverage/profiles/dcm4che.json) | 5.36.0 | 71.43% |
| | `java-jwt` | [JWT verification and algorithm factories](coverage/profiles/auth-java-jwt.json) | 4.6.0 | 7.41% |
| | `jjwt` | [Signed and encrypted token parsing](coverage/profiles/auth-jjwt.json) | 0.13.0 | 40% |
| | `nimbus-jose-jwt` | [JWS signing, verification and algorithm selection, JWE decryption](coverage/profiles/auth-nimbus-jose-jwt.json) | 10.11 | 34.78% |
| Python | `python` | [`hashlib` standard library](coverage/profiles/python-hashlib.json)[^hashlib] | 3.11.18 to 3.15.3 | 83.33% |
| | `cryptography` | [Primitives and Fernet](coverage/profiles/pyca-cryptography.json) | 46.0.0 to 51.0.0 | 73.56% |
| | `pycryptodome` | [Cryptographic primitives](coverage/profiles/pycryptodome.json)[^pycryptodome] | 3.2.1 to 4.8.0 | 64.06% |
| Go[^go-build] | `go` | [`crypto`](coverage/profiles/go-std-crypto.json) | 1.24.0 to 1.27.0 | 62.6% |
| | `golang.org/x/crypto` | [Cryptographic primitives](coverage/profiles/go-x-crypto.json) | v0.45.0 to v0.61.0 | 16.44% |
| C# | `dotnet` | [`System.Security.Cryptography`](coverage/profiles/dotnet-crypto.json) | 8.0.0 to 11.0.0 | 81.99% |
| | | [TLS configuration](coverage/profiles/dotnet-tls.json) | 8.0.0 to 11.0.0 | 88% |
| | `fo-dicom` | [Network TLS](coverage/profiles/fo-dicom.json) | 5.2.0 | 100% |
| | `mailkit` | [Transport security](coverage/profiles/mailkit.json) | 4.8.0 to 5.1.0 | 60% |
| | `npgsql` | [Transport security](coverage/profiles/npgsql.json) | 10.0.0, 11.0.0 | 8.33% |
| C/C++[^cpp-build] | `openssl` | [libcrypto cryptography](coverage/profiles/openssl-crypto.json)[^cpp-coverage] | 1.1.0 to 3.6.0 | 20.77% |

[^coverage]: Coverage is the percentage of in-scope API entry points (such as constructors, methods, and overloads) matched by detection rules in the [committed baseline](coverage/baseline.json), at the newest measured release. Each linked scope profile defines which entry points count for each release.

[^hashlib]: The rules cover 14 named digest constructors and `hashlib.new()` with a recognized algorithm name. The [profile](coverage/README.md#hashlib) also counts `file_digest`, `pbkdf2_hmac`, and `scrypt`, which are still uncovered.

[^go-build]: The default plugin includes Java, Python, and C#. Go detection needs a plugin built with the `go` profile, described under [Build](#build).

[^cpp-build]: C/C++ detection needs a plugin built with the `cpp` profile, and the [C++ Community Plugin (sonar-cxx)](https://github.com/SonarOpenCommunity/sonar-cxx) 2.4.0 or later installed on the server. See [Installation](#c-and-c).

[^cpp-coverage]: The scope is libcrypto's cryptography API: EVP digests, ciphers, MACs, KDFs, keys, signatures, key agreement and KEM, random numbers, HPKE, and the legacy per-algorithm APIs, 828 entry points in 3.6.0. The rules cover the EVP message digests and the selection of an EVP cipher so far: the digest functions such as `EVP_sha256()`, `EVP_MD_fetch`, `EVP_get_digestbyname` and `EVP_Q_digest`, the cipher functions such as `EVP_aes_256_gcm()`, `EVP_CIPHER_fetch` and `EVP_get_cipherbyname`. Names given through header macros, such as `OSSL_DIGEST_NAME_SHA2_256`, `OSSL_CIPHER_NAME_AES_256_GCM` or `NID_sha256`, are not resolved, and neither are `EVP_get_digestbynid` and `EVP_get_cipherbynid`, which are macros themselves. OpenSSL 4.x is not measured yet ([cbomkit/cribrate#21](https://github.com/cbomkit/cribrate/issues/21)).

[^pycryptodome]: Detection covers `Crypto.*` and `Cryptodome.*`; the profile measures `Crypto.*` once. See [measurement limits](coverage/README.md#pycryptodome). RSA, DSA and ECC keys are detected as dependencies of supported operations. Standalone key calls are covered for ElGamal only. A generated peer's `public_key()` may be reported as generic ECDH instead of X25519 or X448. Cipher and signature actions require an unambiguous assigned receiver. bcrypt and HPKE are not covered.

<details>
<summary>Coverage by release</summary>

Where coverage differs between the measured releases, this lists each one. A
newer release can measure lower because it adds API the rules do not cover yet.

| Library or platform ID | API scope | Release | Coverage |
| --- | --- | --- | ---: |
| `jdk` | [Java Cryptography Architecture (JCA)](coverage/profiles/jca.json) | 17 | 58.65% |
| | | 21 | 58.65% |
| | | 25 | 60.91% |
| `bcprov` | [Lightweight API](coverage/profiles/bc-lightweight.json) | 1.81 | 87.07% |
| | | 1.82 | 87.03% |
| | | 1.83 | 86.88% |
| | | 1.84 | 86.42% |
| | | 1.85 | 80.32% |
| | | 1.86 | 78.74% |
| | | 1.87 | 78.47% |
| `pycryptodome` | [Cryptographic primitives](coverage/profiles/pycryptodome.json) | 3.2.1 | 73.58% |
| | | 3.3 | 75% |
| | | 3.4 | 76.27% |
| | | 3.5.0 | 77.05% |
| | | 3.6.0 | 77.05% |
| | | 3.7.0 | 76.19% |
| | | 3.8.0 | 87.3% |
| | | 3.9.0 | 84.62% |
| | | 3.10.1 | 84.62% |
| | | 3.11.0 | 85.07% |
| | | 3.12.0 | 86.11% |
| | | 3.13.0 | 86.11% |
| | | 3.14.0 | 86.11% |
| | | 3.15.0 | 82.67% |
| | | 3.16.0 | 82.67% |
| | | 3.17 | 87.65% |
| | | 3.18.0 | 87.65% |
| | | 3.19.0 | 87.8% |
| | | 3.20.0 | 84.71% |
| | | 3.21.0 | 85.39% |
| | | 3.22.0 | 84.44% |
| | | 3.23.0 | 84.44% |
| | | 3.24.0 | 84.44% |
| | | 4.0.0 | 86.02% |
| | | 4.1.0 | 76.19% |
| | | 4.2.0 | 73.39% |
| | | 4.3.0 | 73.39% |
| | | 4.4.0 | 73.39% |
| | | 4.5.0 | 73.87% |
| | | 4.6.0 | 70.69% |
| | | 4.7.0 | 68.33% |
| | | 4.8.0 | 64.06% |
| `go` | [`crypto`](coverage/profiles/go-std-crypto.json) | 1.24.0 | 79.61% |
| | | 1.25.0 | 78.1% |
| | | 1.26.0 | 66.13% |
| | | 1.27.0 | 62.6% |
| `dotnet` | [`System.Security.Cryptography`](coverage/profiles/dotnet-crypto.json) | 8.0.0 | 84.78% |
| | | 9.0.0 | 85.21% |
| | | 10.0.0 | 87.65% |
| | | 11.0.0 | 81.99% |
| `openssl` | [libcrypto cryptography](coverage/profiles/openssl-crypto.json) | 1.1.0 | 2.15% |
| | | 1.1.1 | 3.22% |
| | | 3.0.0 | 3.08% |
| | | 3.2.0 | 3.02% |
| | | 3.4.0 | 2.96% |
| | | 3.5.0 | 2.91% |
| | | 3.6.0 | 2.9% |

</details>

<details>
<summary>How to find and close coverage gaps</summary>

1. **Find a gap.** The baseline lists `covered` and `uncovered` signatures for
   each in-scope type or package. Use the scope profile filename (without `.json`)
   and the measured release to look up gaps. This example lists the unmatched
   JJWT signatures, including `JwtParser.parseEncryptedClaims(CharSequence)`:

   ```sh
   jq --arg profile auth-jjwt --arg version 0.13.0 '
     .measurements[]
     | select(.profile == $profile and .version == $version)
     | .types
     | map_values(.uncovered | select(length > 0))
   ' coverage/baseline.json
   ```

2. **Add coverage.** Pick an uncovered signature and add or extend a
   [detection rule](docs/DETECTION_RULE_STRUCTURE.md) with a source fixture and a
   test that asserts the expected finding. If the API is missing from the
   measurement, check the [scope profile](coverage/README.md#scope-profiles) first:
   the baseline only lists gaps for APIs selected by the profile.

3. **Verify the gain.** Follow the [coverage tool setup](coverage/README.md#measure-coverage)
   and run `coverage/check-rule-coverage.sh --reports target/coverage-reports` to
   generate full gap reports for your checkout. Once the signature is covered,
   [record the gain in the baseline](coverage/README.md#coverage-check) using the
   updated baseline from your pull request's `rule-coverage` artifact or by running
   `coverage/check-rule-coverage.sh --update` with the CI toolchain versions.

</details>

<details>
<summary>How to support a new language or library</summary>

The plugin is designed in a modular way so that it can be extended to support additional languages and recognition rules to support more libraries.

- To add support for another language or cryptography library, see [*Extending the Sonar Cryptography Plugin to add support for another language or cryptography library*](./docs/LANGUAGE_SUPPORT.md)
- If you just want to know more about the syntax for writing new detection rules, see [*Writing new detection rules for the Sonar Cryptography Plugin*](./docs/DETECTION_RULE_STRUCTURE.md)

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

### C and C++

The plugin detects C and C++ through the [C++ Community Plugin (sonar-cxx)](https://github.com/SonarOpenCommunity/sonar-cxx),
which you install yourself. It is not included in the plugin, and the default JAR has no C/C++ support.

1. Download `sonar-cxx-plugin-<version>.jar` of sonar-cxx 2.4.0 or later from its
   [releases](https://github.com/SonarOpenCommunity/sonar-cxx/releases), currently the pre-release
   [2.4.0-beta.1](https://github.com/SonarOpenCommunity/sonar-cxx/releases/tag/cxx-2.4.0-beta.1),
   and copy it to `$SONARQUBE_HOME/extensions/plugins`. Release 2.3 and earlier lack the symbol
   table and the custom-rule interface the C/C++ checks use.
2. Build the plugin with C/C++ and install that JAR instead of the default one, as described under
   [Build](#build), e.g. `mvn clean package -Passemble,java,python,csharp,cpp`.
3. Restart SonarQube.

A plugin built with C/C++ runs inside sonar-cxx, so SonarQube ignores the whole plugin, every
language included, while sonar-cxx 2.4.0 or later is not installed. The server log then says
`Plugin Sonar Crypto Plugin [crypto] is ignored because its base plugin [cxx] is not installed`,
or `because the version 2.4.0 of required plugin [cxx] is not installed`.

In each C/C++ project, set `sonar.cxx.file.suffixes` (for example `.c,.h,.cpp,.hpp`): sonar-cxx
analyses no files until it is set.

## Using

The plugin provides new rules regarding the use of cryptography for the languages included in its build.
The default JAR provides the **Sonar Cryptography** rule repositories for Java
(`sonar-java-crypto`), Python (`sonar-python-crypto`), and C# (`sonar-cs-crypto`).
A build with Go support includes the `sonar-go-crypto` repository, and a build
with C/C++ support the `sonar-cxx-crypto` repository.

### Add Cryptography Rules to your Quality Profile

In SonarQube, enable the rules you want to run in each language's active quality profile.

| Rule | Languages | Result |
| --- | --- | --- |
| Cryptographic Inventory (CBOM) | `java`, `python`, `csharp`, `go`, `cxx` | Writes detected cryptographic assets to a CycloneDX `cbom.json` in the scan directory. |
| <a name="review-nist-p256"></a>Review NIST P-256 use for post-quantum migration | `java`, `python`, `csharp`, `go` | Raises issues for uses of P-256 (`secp256r1` or `prime256v1`). |
| Do not use MD5 for cryptographic purposes like hashing | `java`, `python`, `cxx` | Raises issues for cryptographic uses of MD5. |

### Scan Source Code

Now you can follow the [SonarQube documentation](https://docs.sonarqube.org/latest/analyzing-source-code/overview/) 
to start your first scan.

### Configuration

| Property                   | Default | Scope   | Description                                                                   |
|----------------------------|---------|---------|-------------------------------------------------------------------------------|
| `sonar.cryptoScanner.cbom` | `cbom`  | Project | Filename (without extension) of the generated CBOM, written as `<name>.json`. |
| `sonar.cryptoScanner.specVersion` | `1.7` | Project | CycloneDX version of the generated CBOM: `1.6` or `1.7`. |
| `sonar.cryptoScanner.purl` | (empty) | Project | [Package URL](https://github.com/package-url/purl-spec) of the software the CBOM describes, e.g. `pkg:maven/com.example/app@1.0.0`. Unset, it is `pkg:generic/<sonar.projectKey>@<sonar.projectVersion>`. |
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
| Python | PyCryptodome (`Crypto.*` and `Cryptodome.*`) | `pycryptodome` |
| Go | golang.org/x/crypto | `golang.org/x/crypto` |
| C# | fo-dicom | `fo-dicom` |
| C# | MailKit | `mailkit` |
| C# | Npgsql (its rule also matches MySqlConnector's `SslMode`) | `npgsql` |
| C# | OpenSSL through P/Invoke | `openssl` |
| C/C++ | OpenSSL | `openssl` |

Platforms, whose rules run unless listed with a release they do not apply to:

| Language | Platform | Id | Release to list |
| --- | --- | --- | --- |
| Java | JDK (JCA, JSSE, `SecureRandom`) | `jdk` | |
| Java | Jakarta / Java EE Servlet API | `servlet` | |
| Java | Jakarta / Java EE RESTful Web Services (JAX-RS) | `jax-rs` | |
| Python | Standard library (`hashlib` digest constructors and `hashlib.new`) | `python` | e.g. `python@3.12`; SHA-3, SHAKE and BLAKE2 constructors require 3.6 or newer |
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

The C/C++ OpenSSL rules also apply only from the release that added their function: `openssl@1.1.0`
skips the 1.1.1 digests (SHA-3, SHAKE, SHA-512/t and SM3), and `openssl@1.1.1` also skips
`EVP_MD_fetch` and `EVP_Q_digest`, which 3.0 added.

</details>

### Visualizing your CBOM

Once you have scanned your source code with the plugin, and obtained a `cbom.json` file, you can use [CBOMkit](https://github.com/cbomkit/cbomkit) service to know more about it.
It provides you with general insights about the cryptography used in your source code and its compliance with post-quantum safety.
It also allows you to explore precisely each cryptography asset and its detailed specification, and displays where it appears in your code.

## Example Output

By default, the plugin writes `cbom.json` in [CycloneDX 1.7 CBOM format](https://cyclonedx.org/capabilities/cbom/).
This example comes from scanning a Java class that generates an AES-128 secret key
using the JDK and an ML-DSA-44 signing key pair using Bouncy Castle 1.85.2. The scan
has [experimental behavior annotations](#configuration) enabled.

```json
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.7",
  "serialNumber": "urn:uuid:e847c095-a89a-4f3a-a9f5-7e6b37e0cd58",
  "version": 1,
  "metadata": {
    "timestamp": "2026-12-13T11:41:58Z",
    "tools": {
      "services": [
        {
          "provider": { "name": "PQCA" },
          "name": "Sonar Cryptography Plugin",
          "version": "2.0.0-SNAPSHOT"
        }
      ]
    },
    "component": {
      "type": "application",
      "bom-ref": "scanned-application",
      "name": "scanned-application",
      "properties": [
        {
          "name": "cbomkit:behaviors",
          "value": "{\"instances\":[{\"bom-ref\":\"urn:cbomkit:behavior:0fb70075-a644-326b-8857-7ac2ffecdc0a\",\"behavior\":\"security:cryptography:generatesKey\",\"actors\":[\"scanned-application\"]}]}"
        }
      ]
    }
  },
  "components": [
    {
      "type": "cryptographic-asset",
      "bom-ref": "bc7027c4-5022-4a3d-92b1-86f020089c57",
      "name": "AES-128",
      "evidence": {
        "occurrences": [
          {
            "location": "src/main/java/com/example/CryptoConfig.java",
            "line": 14,
            "offset": 33,
            "additionalContext": "javax.crypto.KeyGenerator#getInstance(Ljava/lang/String;)Ljavax/crypto/KeyGenerator;"
          }
        ]
      },
      "cryptoProperties": {
        "assetType": "algorithm",
        "algorithmProperties": {
          "primitive": "block-cipher",
          "algorithmFamily": "AES",
          "parameterSetIdentifier": "128",
          "cryptoFunctions": ["keygen"]
        },
        "oid": "2.16.840.1.101.3.4.1"
      }
    },
    {
      "type": "cryptographic-asset",
      "bom-ref": "6ae7eab1-6784-434b-b7e2-7d54708faeaa",
      "name": "ML-DSA-44",
      "properties": [
        { "name": "cbomkit:library", "value": "bcprov@[1.84,)" }
      ],
      "evidence": {
        "occurrences": [
          {
            "location": "src/main/java/com/example/CryptoConfig.java",
            "line": 20,
            "offset": 46,
            "additionalContext": "org.bouncycastle.crypto.generators.MLDSAKeyPairGenerator#<init>()V"
          }
        ]
      },
      "cryptoProperties": {
        "assetType": "algorithm",
        "algorithmProperties": {
          "primitive": "signature",
          "algorithmFamily": "ML-DSA",
          "parameterSetIdentifier": "44",
          "cryptoFunctions": ["keygen"]
        },
        "oid": "2.16.840.1.101.3.4.3.17"
      }
    },
    {
      "type": "cryptographic-asset",
      "bom-ref": "156ad0e6-a570-4fd4-ad1e-368eef5c1695",
      "name": "secret-key@156ad0e6-a570-4fd4-ad1e-368eef5c1695",
      "evidence": {
        "occurrences": [
          {
            "location": "src/main/java/com/example/CryptoConfig.java",
            "line": 14,
            "offset": 33,
            "additionalContext": "javax.crypto.KeyGenerator#getInstance(Ljava/lang/String;)Ljavax/crypto/KeyGenerator;"
          }
        ]
      },
      "cryptoProperties": {
        "assetType": "related-crypto-material",
        "relatedCryptoMaterialProperties": {
          "type": "secret-key",
          "algorithmRef": "bc7027c4-5022-4a3d-92b1-86f020089c57",
          "relatedCryptographicAssets": [
            { "type": "algorithm", "ref": "bc7027c4-5022-4a3d-92b1-86f020089c57" }
          ],
          "size": 128
        }
      }
    }
  ],
  "dependencies": [
    {
      "ref": "156ad0e6-a570-4fd4-ad1e-368eef5c1695",
      "dependsOn": ["bc7027c4-5022-4a3d-92b1-86f020089c57"]
    }
  ]
}
```

- `evidence.occurrences` identifies the source file, line, offset, and matched API signature.
- The secret key links to AES-128 through `relatedCryptographicAssets`, the legacy `algorithmRef`, and the dependency graph.
- `cbomkit:library` records the Bouncy Castle release range for the rule that matched ML-DSA-44. See [Library releases](#library-releases).
- `cbomkit:behaviors` stores the inferred `generatesKey` behavior as a JSON string on the application metadata. This property requires [explicit opt-in](#configuration).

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
include Go or C/C++, activate `assemble` with one or more of the `java`,
`python`, `csharp`, `go`, and `cpp` profiles.[^analyzer-licensing] This command builds a JAR for Go and C#.

```bash
mvn clean package -Passemble,go,csharp
```

Find the JAR in `sonar-cryptography-plugin/target/`. Custom builds append the
language IDs in alphabetical order, so this build produces
`sonar-cryptography-plugin-<version>-csharp-go.jar`. Install one plugin JAR per
SonarQube instance.

A build with the `cpp` profile needs sonar-cxx 2.4.0 or later on the server,
which runs its checks; see [C and C++](#c-and-c). Add the other languages you
use, e.g. `mvn clean package -Passemble,java,python,csharp,cpp` for the default
languages and C/C++.

[^analyzer-licensing]: We introduced these build profiles after SonarSource changed the license of its analyzers ([announcement](https://www.sonarsource.com/blog/better-free-sonarqube-experience/)). The profiles decide which analyzers a JAR depends on or bundles. The plugin uses the Java and Python analyzers installed in SonarQube and, with the `cpp` profile, the installed sonar-cxx plugin. The Go analyzer is bundled only when the `go` profile is selected. See the [License section](#license).

### Standalone C/C++ library

To scan C and C++ from Java without a SonarQube server, build `sonar-cryptography-lib`
with the `cpp` profile. It packages the sonar-cxx parser and uses the same OpenSSL
rules as the plugin.

```sh
mvn clean verify -Psonar-cryptography-lib,assemble,cpp -pl sonar-cryptography-lib -am
```

With the library and its runtime dependencies on the classpath, scan a
single module, including its tests:

```java
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Set;
import org.pqca.scanning.Language;
import org.pqca.scanning.LanguageAdapter;
import org.pqca.scanning.SourceModule;
import org.pqca.scanning.cpp.CppScannerService;

class ScanCpp {
    public static void main(String[] args) throws Exception {
        // Select C/C++ sources and headers in one walk. Skip Git metadata and build output,
        // such as CMake's compiler checks and downloaded dependencies.
        var root = Path.of(args[0]).toAbsolutePath().normalize();
        var cpp = LanguageAdapter.bundled().get(Language.CPP);
        var skipped = Set.of(".git", "build", "CMakeFiles");
        SourceModule module;
        try (var files = Files.find(root, Integer.MAX_VALUE, (path, attrs) -> attrs.isRegularFile())) {
            var selected = files
                    .filter(path -> {
                        for (Path part : root.relativize(path)) {
                            if (skipped.contains(part.toString())) {
                                return false;
                            }
                        }
                        return cpp.accepts(path);
                    })
                    .toList();
            module = new SourceModule(root, selected);
        }

        // Scan only the selected files and write their inventory.
        var scanner = new CppScannerService(root.toFile());
        scanner.scan(List.of(module)).cbom().write("cbom.json");
    }
}
```

No compilation is required. The walk includes tests; drop them from `selected`
if you want them out of the inventory. To limit the rules to a particular
OpenSSL release, call `scanner.setLibraries("openssl@3.0")` before scanning.
For a checkout with multiple modules, `cpp.isModule(directory)` checks for
`CMakeLists.txt` and Makefiles. See the [library example](sonar-cryptography-lib/README.md#scan-files-from-one-checkout-walk)
for grouping files by language and module.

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
[Apache License 2.0](LICENSE.txt). Which third-party components a plugin JAR
contains, and so which licenses apply to it, depends on the languages you
build it with (see [Build](#build)).

| Language | Profile | Built by default | Bundled in the JAR | Required in SonarQube |
|---|---|---|---|---|
| Java | `java` | yes | — | SonarJava (included with SonarQube) |
| Python | `python` | yes | — | SonarPython (included with SonarQube) |
| C# | `csharp` | yes | [CBOMkit C# parser](https://github.com/fynnth/cbomkit-csharp-parser) (EPL-2.0), ANTLR 4 runtime (BSD-3-Clause) | — |
| C/C++ | `cpp` | no (opt-in) | — | [sonar-cxx](https://github.com/SonarOpenCommunity/sonar-cxx) 2.4.0+ (LGPL-3.0) |
| Go | `go` | no (opt-in) | [sonar-go](https://github.com/SonarSource/sonar-go), see [Go builds](#go-builds) | — |

Every build also bundles shared libraries under Apache-2.0, MIT, and BSD
licenses. Each JAR's `META-INF/THIRD-PARTY-NOTICES.txt` lists exactly the
components that JAR contains, with their license texts.

### Go builds

Builds with the `go` profile bundle sonar-go, which is licensed under the
[Sonar Source-Available License v1.0](https://www.sonarsource.com/license/ssal-1-0-0/)
(SSAL). SSAL limits the purposes the analyzer may be used for. Check that your
use is allowed before you build or distribute a Go-enabled JAR. These JARs
include the analyzer's original legal files and its corresponding source under
`META-INF/third-party/`. `META-INF/THIRD-PARTY-NOTICES.txt` describes how those
sources match the published binaries.
