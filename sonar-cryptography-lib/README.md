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
