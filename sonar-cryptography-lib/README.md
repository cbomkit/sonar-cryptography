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

## Scan files from one checkout walk

`LanguageAdapter.bundled()` returns the languages in this build. You can group
paths for all of them during one walk and send every finding to the same
collector. In this example `root` is the absolute checkout path and `files`
provides the absolute paths of regular files selected by your walk.

```java
import com.ibm.output.cyclondx.CBOMOutputFile;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.pqca.scanning.Language;
import org.pqca.scanning.LanguageAdapter;
import org.pqca.scanning.SourceModule;

var adapters = LanguageAdapter.bundled();
var groups = new EnumMap<Language, Map<Path, List<Path>>>(Language.class);
for (Path file : files) {
    for (var entry : adapters.entrySet()) {
        var adapter = entry.getValue();
        if (!adapter.accepts(file)) {
            continue;
        }

        // The nearest module owns this file. Loose files belong to the checkout.
        Path owner = file.getParent();
        while (!owner.equals(root) && !adapter.isModule(owner)) {
            owner = owner.getParent();
        }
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

Apply your exclusions and symlink policy during the walk. Supply each file
once, including any tests you want scanned. `scan` uses the supplied grouping
and reports paths relative to `root`. Its result contains timing and source
counts; `cbom()` is `null`. A missing input raises `IOException`.

Include `go.mod` for Go module metadata. Java works without a build and can
use selected `.jar` and `.zip` files for type resolution. These supporting
files do not count as sources.

### Migrating from `ProjectModule`

Both `ScannerService.scan` methods now take `List<SourceModule>`. Recompile
callers and handle `IOException` at scan time. A configured scanner can use
the same selection as the adapter:

```java
import org.pqca.scanning.java.JavaScannerService;

var scanner = new JavaScannerService(root.toFile());
var modules = List.of(new SourceModule(root, List.of(root.resolve("src/Hash.java"))));
var report = scanner.scan(modules).cbom();
```

Use `scanner.scan(modules, collector)` to share findings. Java scans unbuilt
sources by default. Call `scanner.setRequireBuild(true)` to require artifacts.

`IndexingService`, `index()` and the five language-specific indexers are
deprecated. The built-in walk keeps its default exclusions and returns
`SourceModule` with absolute `directory()` and `files()` paths. When migrating
to `LanguageAdapter`, apply any exclusions you want to keep during your walk.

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
it can report the signature and the digest it covers:

```java
import com.ibm.mapper.model.algorithms.ECDSA;
import com.ibm.mapper.model.algorithms.SHA2;
import com.ibm.mapper.model.material.DigestMaterial;
import com.ibm.mapper.model.material.SignatureMaterial;
import java.util.List;

var ecdsa = new ECDSA(location);
ecdsa.put(new SHA2(512, location));
var digest = DigestMaterial.builder(location).algorithm(new SHA2(512, location)).build();
var signature = SignatureMaterial.builder(location).format("CMS").algorithm(ecdsa).build();
signature.addDigest(digest);
signature.addSigner(certificate);
output.add(List.of(signature, digest, certificate));
```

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
