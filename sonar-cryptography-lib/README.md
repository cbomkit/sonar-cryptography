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
