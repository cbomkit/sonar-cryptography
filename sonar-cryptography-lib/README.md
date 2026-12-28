# Sonar Cryptography Library

The published `sonar-cryptography-lib` includes Java, Python, and C#. To build
a custom library, select the languages with the `assemble` profile. Run this
command from the repository root to add Go to the default languages.

```bash
mvn clean package -Psonar-cryptography-lib,assemble,java,python,csharp,go \
  -pl :sonar-cryptography-lib -am
```

Find `sonar-cryptography-lib-<version>-csharp-go-java-python.jar` under
`sonar-cryptography-lib/target/`. Select `assemble,go` for a Go-only library.
The `go` profile includes the Go adapter and bundles the SSAL-licensed
SonarGo analyzer. Custom library builds are for local use and skip Maven
deployment. Add `cpp` to include C/C++.

`LanguageAdapter.bundled()` reads a registry that the build generates for the
selected languages. Each selection writes its own
`target/generated-sources/languages-<ids>` folder. Before an IDE can compile the
library, run `mvn -Psonar-cryptography-lib -pl sonar-cryptography-lib -am clean initialize`
for the selection you want, so the IDE sees only that selection's registry.

## Scan files from one checkout walk

`LanguageAdapter.bundled()` returns the languages in this build. You can group
paths for all of them during one walk and send every finding to the same
collector. In this example `root` is the absolute, normalized checkout path and
`files` provides the absolute paths of regular files your walk selected under
`root`.

```java
import com.ibm.output.cyclondx.CBOMOutputFile;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.pqca.scanning.Language;
import org.pqca.scanning.LanguageAdapter;
import org.pqca.scanning.SourceModule;

var adapters = LanguageAdapter.bundled();
var groups = new EnumMap<Language, Map<Path, List<Path>>>(Language.class);
var owners = new EnumMap<Language, Map<Path, Path>>(Language.class);
for (Path file : files) {
    for (var entry : adapters.entrySet()) {
        var adapter = entry.getValue();
        if (!adapter.accepts(file)) {
            continue;
        }

        // The nearest module owns this file. Loose files belong to the checkout.
        // isModule reads the disk, so remember each directory's owner.
        var known = owners.computeIfAbsent(entry.getKey(), key -> new HashMap<>());
        Path owner = known.computeIfAbsent(file.getParent(), directory -> {
            Path candidate = directory;
            while (candidate.startsWith(root) && !candidate.equals(root)
                    && !adapter.isModule(candidate)) {
                candidate = candidate.getParent();
            }
            return candidate.startsWith(root) ? candidate : root;
        });
        groups.computeIfAbsent(entry.getKey(), key -> new LinkedHashMap<>())
                .computeIfAbsent(owner, key -> new ArrayList<>()).add(file);
        break;
    }
}

// Build one CBOM after all languages have contributed their occurrences.
var output = new CBOMOutputFile();
for (var group : groups.entrySet()) {
    var modules = group.getValue().entrySet().stream()
            .map(entry -> new SourceModule(entry.getKey(), entry.getValue()))
            .toList();
    adapters.get(group.getKey()).scan(root, modules, output::add);
}
var bom = output.getBom();
```

Apply your exclusions and symlink policy during the walk. Supply each module
and each file once, including any tests you want scanned. `scan` uses the
supplied grouping and reports paths relative to `root`. Its result contains
timing and source counts; `cbom()` is `null`. It reads every selected file
before the analyzer starts: an unreadable or missing file raises `IOException`,
and an invalid selection raises `IllegalArgumentException`, before any finding
is delivered. If the collector throws, the scan stops before the next module and
rethrows that exception.

To run only the rules for the library releases a project uses, pass them as the
last argument, e.g. `scan(root, modules, output::add, "bcprov@1.81")`.

Include `go.mod` for Go module metadata. Java resolves types from the JDK, the
sources selected for the same module and any `.jar` and `.zip` files selected in
the scan. It never reads other files in the checkout, so group sources that
refer to each other into one module. It skips, with a warning, an archive it
cannot use safely:

- a path containing the classpath separator, `\`, `[` or `]`, which the
  compiler would reinterpret;
- `rt.jar`, `android.jar` or a name ending in `jrt-fs.jar`, which would replace
  the running JDK;
- an archive that cannot be read, has a class larger than 64 MiB, or whose
  classes inflate to more than 1 GiB in total.

Supporting files do not count as sources.

### Migrating from `ProjectModule`

This change ships in 2.1.0. `org.pqca.indexing.ProjectModule` is gone, and
`org.pqca.scanning.SourceModule` takes its place in both `IScannerService.scan`
methods and in `IndexingService.index()`. Recompile callers and handle
`IOException` at scan time. A configured scanner can use the same selection as
the adapter:

```java
import org.pqca.scanning.java.JavaScannerService;

var scanner = new JavaScannerService(root.toFile());
var modules = List.of(new SourceModule(root, List.of(root.resolve("src/Hash.java"))));
var report = scanner.scan(modules).cbom();
```

Use `scanner.scan(modules, collector)` to share findings. A `ProjectModule`
maps to a `SourceModule` like this:

| `ProjectModule` | `SourceModule` |
| --- | --- |
| `identifier()` | `root.relativize(directory())` |
| `packagePath()` | `directory()`, now absolute |
| `inputFileList()` | `files()`, the absolute path of each input (`Path.of(inputFile.uri())`) |

The scanner now reads the files itself, so callers can no longer hand it
prebuilt `InputFile`s with in-memory contents, `Type.TEST` or another language
key. Every input is a main source of the language its name implies.

The scanner also checks the selection. A scan throws `IllegalArgumentException`
for a relative path, a module outside the scanner's project directory or listed
twice, a file outside its module or listed twice, and a name the language does
not accept. Files outside the project directory used to keep absolute paths in
the evidence; now the scan rejects them. A file that is missing or no longer a
regular file raises `IOException`. When the collector throws, the scan used to
continue in some languages; now every language stops before its next module
and rethrows the collector's exception.

Java now scans unbuilt sources by default. In 2.0.x, `requireBuild` defaulted
to `true` and an unbuilt project failed the scan. The scanner now logs a warning
when no build artifacts are configured or selected. Call
`scanner.setRequireBuild(true)` to fail such scans again. A selected `.jar` or
`.zip` the scanner can use counts as an artifact, including build tool archives
such as `gradle-wrapper.jar`.

`IndexingService`, `index()` and the five language-specific indexers are
deprecated since 2.1.0. The built-in walk keeps its default exclusions, skips
unreadable files with a warning and returns `SourceModule` with absolute
`directory()` and `files()` paths. `getMainBuildType()` and the `IBuildType`
enums remain on the indexers only. When migrating to `LanguageAdapter`, apply
any exclusions you want to keep during your walk.

Subclasses of `IndexingService` or `ScannerService` need changes:

- `IndexingService` takes a `LanguageFiles` and a display name in place of the
  language key and extension. Its `languageIdentifier` and
  `languageFileExtension` fields and its `createTestFileBuilder`,
  `isLanguageFile` and `getLanguage` methods are gone; use
  `LanguageFiles.isInput` instead. `GoIndexService` no longer has public
  `isLanguageFile` and `getLanguage` methods.
- `ScannerService` takes a `LanguageFiles`, and `analyze` receives the decoded
  `ScanInputs` and a `Findings` collector. Only this library's scanners are
  supported subclasses.

### Migrating progress and repository metadata

The library no longer sends progress events to a client. Use the `File`
constructor for each scanner or indexer. Remove imports of `org.pqca.progress`
and catches for `ClientDisconnected`. Scans still throw `IOException` for
unreadable inputs.

Use `scan(modules, collector)` to receive findings as the analyzer produces
them. The scanner logs module starts and returns timing and source counts in
`ScanResultDTO`. `ScannerService.deduplicateFindings()` only filtered progress
events and has been removed. `CBOMOutputFile` still combines occurrences in
the report.

`CBOM.addMetadata()` has also been removed. Set the tool with
[`CBOMOptions`](#cbom-metadata) and add any Git properties to
`cbom.cycloneDXbom().getMetadata()` before serialization. The CBOMkit CLI
already supplies its own tool and repository information.

## CBOM metadata

Source scans report the `build` phase and name the Sonar Cryptography Plugin
as the tool. When collecting findings from a container image, for example,
set the phase and tool on `CBOMOptions`:

```java
import com.ibm.output.cyclondx.CBOMOptions;
import com.ibm.output.cyclondx.CBOMOutputFileFactory;
import org.cyclonedx.model.LifecycleChoice;

var options = CBOMOptions.builder()
        .phase(LifecycleChoice.Phase.POST_BUILD)
        .tool(new CBOMOptions.Tool("Image Scanner", "Example", "1.2.3"))
        .build();
var output = new CBOMOutputFileFactory(options).createOutputFormat(nodes);
```

Use `LifecycleChoice.Phase.OPERATIONS` for configuration read from a running
system. To configure the CBOM returned by a `ScannerService`, call
`scanner.setOptions(options)` before the first scan.

## Decoded ASN.1 identifiers

Choose a mapper by the field you decoded. Pass dotted OIDs directly. For
example, an EC subject key on P-256 and an RSA-PSS issuer signature with
SHA-256 have separate identifiers and parameters:

```java
import com.ibm.mapper.mapper.asn1.Asn1KeyMapper;
import com.ibm.mapper.mapper.asn1.Asn1SignatureMapper;
import com.ibm.mapper.model.KeyLength;
import com.ibm.mapper.model.SaltLength;

var subject = new Asn1KeyMapper().map("1.2.840.10045.2.1", "1.2.840.10045.3.1.7", location);
var signatures = new Asn1SignatureMapper();
var issuer = signatures.map("1.2.840.113549.1.1.10", "2.16.840.1.101.3.4.2.1", location);

// The scanner also decoded MGF1 with SHA-384 and a 32-octet salt.
var mask = signatures.mapMaskGenAlgorithm(
        "1.2.840.113549.1.1.8", "2.16.840.1.101.3.4.2.2", location);
var pss = issuer.node().orElseThrow();
mask.node().ifPresent(pss::put);
pss.put(new SaltLength(32 * Byte.SIZE, location));
pss.put(new KeyLength(3072, location)); // Known issuer key size.
```

`node()` returns an optional model node, here `EC-secp256r1` and
`RSA-PSS-SHA-256-MGF1-256-3072`. The mask's SHA-384 digest stays under
MGF1. The result keeps `oid()` and `parameterOid()` even when
the mapper cannot identify them. Use `parse(oid, location)` when you only
need the node and have no parameters. `Asn1CurveMapper` also resolves a
named curve on its own.

Decode the container and any explicit curve parameters in your scanner.
Pass `null` for missing or unreadable identifiers and omit unknown lengths.
For a valid PSS parameter sequence, apply the [RFC 4055 §3.1 defaults](https://www.rfc-editor.org/rfc/rfc4055#section-3.1)
to omitted fields: SHA-1 (`1.3.14.3.2.26`), MGF1 with SHA-1 and a 20-octet
salt. `SaltLength` takes bits. An absent or unreadable sequence leaves PSS
generic. Only `hashAlgorithm` supplies the signing hash. The mask and CMS
content digest have their own declarations.

## Decoded X.509 certificates

Use `Certificate.builder(location)` to supply the fields your scanner decoded.
For example, for a JCA `X509Certificate` named `cert` with a known signing usage
and a private extension:

```java
import com.ibm.mapper.model.Certificate;
import com.ibm.mapper.model.CertificateExtensions;
import com.ibm.mapper.model.PublicKey;
import com.ibm.mapper.model.Sha256Fingerprint;
import java.util.Set;

var extensions = CertificateExtensions.builder()
        .keyUsage(Set.of(CertificateExtensions.KeyUsage.DIGITAL_SIGNATURE))
        .addExtension("1.2.3.4", "internal")
        .build();

byte[] spki = cert.getPublicKey().getEncoded();
var key = new PublicKey(location, "DER", null, spki, Sha256Fingerprint.of(spki).hex());
var certificate = Certificate.builder(location)
        .identity(Sha256Fingerprint.of(cert.getEncoded()).hex())
        .subjectPublicKey(key)
        .subjectName(cert.getSubjectX500Principal().getName())
        .issuerName(cert.getIssuerX500Principal().getName())
        .serialNumber(cert.getSerialNumber())
        .fingerprint(Sha256Fingerprint.of(cert.getTBSCertificate()))
        .extensions(extensions)
        .build();
```

Rules read `certificate.getSerialNumber()` and `certificate.getExtensions().keyUsage()`
directly. Omit unknown fields: an absent `basicConstraints` extension is distinct
from `new CertificateExtensions.BasicConstraints(false, null)`.

Use `addExtension(nameOrOid, value)` for extensions without typed fields.
Rules can look them up in `certificate.getExtensions().additionalExtensions()`.
These are separate from component properties such as trust program membership.

CycloneDX 1.7 treats `authorityInformationAccess`, `certificatePolicies`,
`crlDistributionPoints` and `signedCertificateTimestamp` as common extensions.
The writer omits them if their value is `null`. Other names and OIDs use the
custom form, where `null` reports the extension's presence by name alone.

CycloneDX 1.7 defines the certificate fingerprint **excluding the signature**.
The SHA-256 hash of `cert.getEncoded()` can still identify duplicate occurrences.
Only supply a file extension when it describes the certificate itself, for
example `crt` for a PEM certificate in `ca.crt`.

For a comparable public-key fingerprint, pass the complete DER-encoded
`SubjectPublicKeyInfo` to `PublicKey` with format `DER`. Decode PEM and other
representations first. The writer preserves other supplied formats and bytes
but omits their fingerprints.

The fifth argument to `PublicKey` is an optional identity. Pass the same
identity for standalone copies and certificate subject keys to collect their
occurrences on one `public-key@id:<identity>` component. Each certificate
keeps its own identity and links to the shared key. The first key's UUID
remains its `bom-ref`. Omit the argument or pass `null` or a blank string to
keep UUID-based grouping, even when the public bytes match.

CycloneDX 1.6 omits fingerprints, serial numbers, file extensions and
certificate extensions. Use `CBOM.formJSON` to read 1.7 reports: Core 13.5.0's
default Java types discard these fields on input.

## Signatures, digests and time stamps

Use `node instanceof com.ibm.mapper.model.ICryptographyMaterial` to find keys,
credentials, signatures, digests and tokens. Use `node.is(SignatureMaterial.class)`
to select an exact kind. Algorithm parameters such as `SaltLength` stay outside
the interface even when CycloneDX reports them as material.

When a scanner decodes a CMS `SignerInfo` and matches it to `certificate`,
map `signatureAlgorithm` and `digestAlgorithm` separately. For example,
this signer declares ECDSA with SHA-512 and a SHA-512 content digest:

```java
import com.ibm.mapper.mapper.asn1.Asn1DigestMapper;
import com.ibm.mapper.mapper.asn1.Asn1SignatureMapper;
import com.ibm.mapper.model.material.DigestMaterial;
import com.ibm.mapper.model.material.SignatureMaterial;
import java.util.List;

var hash = new Asn1DigestMapper().map("2.16.840.1.101.3.4.2.3", location);
var scheme = new Asn1SignatureMapper().mapCms("1.2.840.10045.4.3.4", null, location);
var digest = DigestMaterial.builder(location).algorithm(hash.node().orElse(null)).build();
var signature = SignatureMaterial.builder(location)
        .format("CMS").algorithm(scheme.node().orElse(null)).build();
signature.addDigest(digest);
signature.addSigner(certificate);
output.add(List.of(signature, digest, certificate));
```

`mapCms` also accepts `rsaEncryption` as a CMS signature without inferring
a hash. The X.509 issuer mapper rejects that key identifier.

A signature's algorithm needs a `Signature` kind, and a digest's algorithm a
`MessageDigest` kind; the builder rejects anything else. RSA defaults to
public-key encryption, so create an RSA signer as `new RSA(Signature.class, location)`.
RSA-PSS is a `ProbabilisticSignatureScheme`, so look the algorithm up with
`getAlgorithm()` rather than `hasChildOfType(Signature.class)`. A material
accepts no other children: add facts with `addProperty` and links with the
typed methods below.

For an RFC 3161 time stamp, attach a `TokenMaterial` with `signature.addTimestamp(token)`.
Use `token.addMessageImprint(imprint)` and `token.addSignature(tokenSignature)`
to link the token to its own digest and signature. A token has no algorithm.
Add each target to the report separately. The writer omits unresolved links and
performs no verification.

Use `.identity(id)` to group occurrences of the same kind across files. The
identifier appears verbatim in the component name, `<type>@id:<identity>`, and
`asString()` returns that name. Occurrences with the same identity merge and
the component lists all of their links, so compute the identifier over a whole
encoding, such as the SHA-256 of the DER `SignerInfo`. Never derive it from a
secret or the signed content alone, and leave it out when there is no safe
identifier. Pass `format` a constant chosen by the scanner, never a value read
from the file. The identifier, format, properties and evidence all appear in
the report, so keep signature bytes, digest values, signed content and secrets
out of these fields.
See the [material model and CycloneDX examples](../docs/spec/related-crypto-material.md).
