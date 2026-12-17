# Sonar Cryptography Library

The published `sonar-cryptography-lib` includes Java, Python, and C#. To build
a custom library, select the languages with the `assemble` profile. Run this
command from the repository root to build all four languages.

```bash
mvn clean package -Psonar-cryptography-lib,assemble,java,python,csharp,go \
  -pl :sonar-cryptography-lib -am
```

Find `sonar-cryptography-lib-<version>-csharp-go-java-python.jar` under
`sonar-cryptography-lib/target/`. Select `assemble,go` for a Go-only library.
The `go` profile includes both `GoIndexService` and `GoScannerService` and
bundles the SSAL-licensed SonarGo analyzer. Custom library builds are for local
use and skip Maven deployment.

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

Pass `com.ibm.mapper.model.CertificateMetadata` as the last argument to the
`Certificate` constructor. `certificate.getMetadata()` exposes the decoded
values to rules. Use `null` for unknown scalar values and empty collections for
missing usages or names. A missing `basicConstraints` extension is distinct
from an explicit `new CertificateMetadata.BasicConstraints(false, null)`.

CycloneDX 1.7 defines the certificate fingerprint **excluding the signature**.
For a JCA `X509Certificate` named `cert`, use
`Sha256Fingerprint.of(cert.getTBSCertificate())`. The SHA-256 hash of
`cert.getEncoded()` can still identify duplicate occurrences. Only supply a
file extension when it describes the certificate itself, for example `crt`
for a PEM certificate in `ca.crt`.

For a comparable public-key fingerprint, pass the complete DER-encoded
`SubjectPublicKeyInfo` to `PublicKey` with format `DER`. Decode PEM and other
representations first. The writer preserves other supplied formats and bytes
but omits their fingerprints.

These fields are omitted from 1.6 output. Use `CBOM.formJSON` to read 1.7
reports: Core 13.5.0's default Java types discard these fields on input.
