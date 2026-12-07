# ADR — Select language modules when building the Sonar Cryptography plugin

**Status** — Proposed

## Why change the plugin build?

`sonar-cryptography-plugin/pom.xml` declares four language dependencies and
lists their SonarQube manifest keys. `CryptographyPlugin` and `ScannerManager`
also name the languages directly. A single build-time selection should control
which modules the JAR contains, which checks SonarQube registers, and which
findings reach the cryptography bill of materials (CBOM).

The default plugin and the default `sonar-cryptography-lib` both include Java,
Python, and C#. Go is available through an explicit plugin selection.

## How does one plugin POM select the languages?

Use the existing `sonar-cryptography-plugin/pom.xml` to build one installable
JAR per invocation. It already declares `<packaging>sonar-plugin</packaging>`
and the artifact ID `sonar-cryptography-plugin`. Every selection uses the same
`CryptographyPlugin`, `Configuration`, `OutputFileJob`, and `ScannerManager`
sources in `sonar-cryptography-plugin/src/main/java/com/ibm/plugin/`.
What varies is the set of language modules on the plugin's compile classpath.

Move the four language dependencies from the top-level `<dependencies>` into
`<profiles>` in that POM.

| Profile | What it contributes |
| --- | --- |
| `plugin` | Active by default. Declares `com.ibm:java`, `com.ibm:python`, and `com.ibm:csharp` as direct dependencies. |
| `assemble` | Explicitly requests a custom build. Starts with zero languages so the caller can choose the whole set. |
| `java`, `python`, `go`, `csharp` | Each profile adds its own module as one direct dependency. |

From the repository root, run `mvn clean package` for the default plugin or
`mvn clean package -Passemble,<profiles>` with a comma-separated list of language
profiles. Activating `assemble` or a language profile disables the default
`plugin` profile. Add one profile per new language and include its dependency
in `plugin` if it should ship by default.
[Maven profile activation](https://maven.apache.org/guides/introduction/introduction-to-profiles.html#active-by-default)

The root `pom.xml` still lists the modules Maven builds and tests. The plugin
POM controls which of those modules go into the JAR under
`sonar-cryptography-plugin/target/`. Keep the default JAR's existing filename.
Append the selected language IDs in alphabetical order to custom JAR filenames.
Use that suffix as the Maven classifier if publishing them alongside the default.

Run Maven with JDK 21 or newer. Every plugin selection gets its
`Jre-Min-Version` from the root `maven.compiler.release` property, currently
`21`. [#587](https://github.com/cbomkit/sonar-cryptography/pull/587)

### Analyzer compatibility is a separate change

Use the Java and Python analyzers installed in SonarQube. Register rule
definitions for every selected language. Load each language's
scanner extensions and access its scan state only when its analyzer is
available. That lets the default plugin scan a C# project when the scanner
loads neither Java nor Python. Generate `Plugin-RequirePlugins` from the
selected languages to declare the analyzer versions required on the server.
[#580](https://github.com/cbomkit/sonar-cryptography/pull/580)

`main` currently bundles sonar-java `8.22.0.41895` and sonar-python
`5.31.0.36502`. For the server-provided build, the Java and Python detection
modules use only public Sonar APIs and compile and test against the minimum
supported versions. Use sonar-java `8.22.0.41895` and sonar-python
`5.14.2.29072`, as proposed in #580.
Generate `Plugin-RequirePlugins` from the same Maven version properties and
also test against sonar-python `5.31.0.36502` for compatibility with the current
bundled version. [#587](https://github.com/cbomkit/sonar-cryptography/pull/587) ·
[#580](https://github.com/cbomkit/sonar-cryptography/pull/580)

The library uses the older LGPL releases listed below. Published plugin and
library JARs must exclude SSAL-licensed Java and Python analyzer code, including
transitive copies.
[Sonar analyzer licensing](https://www.sonarsource.com/license/)

## What belongs in each language module?

The `java` module already owns its detection implementation under
`java/src/main/java/com/ibm/engine/language/java/`. `JavaAggregator` constructs
`JavaLanguageSupport` directly. Python, Go, and C# still keep their detection
implementations in `engine` and construct them through `LanguageSupporter`.
[Merged PR #578](https://github.com/cbomkit/sonar-cryptography/pull/578)

Apply the same ownership pattern to those three languages. All four modules
still need a registration class that tells the plugin which checks to load.
Java paths in the tree are relative to each module's `src/main/java/com/ibm/`.
Move each package with its tests, preserving the package name.

```text
.
├── pom.xml                                     EDIT  move analyzer declarations to <dependencyManagement>
├── engine/
│   ├── pom.xml                                 EDIT  move the C# parser and ANTLR runtime to csharp/pom.xml
│   ├── engine/language/ILanguageSupport.java   KEEP  shared detection interface
│   └── engine/language/LanguageSupporter.java  DELETE  after migrating Python, Go, and C#
├── java/
│   ├── pom.xml                                 EDIT  declare sonar-java-plugin
│   ├── src/main/resources/META-INF/cryptography/language.properties  ADD
│   └── plugin/JavaLanguageModule.java          ADD   supply JavaScannerRuleDefinition, JavaCheckRegistrar, and JavaDetachedIssueSensor
├── python/
│   ├── pom.xml                                 EDIT  declare sonar-python-plugin
│   ├── src/main/resources/META-INF/cryptography/language.properties  ADD
│   ├── engine/language/python/                 MOVE from engine
│   ├── plugin/PythonAggregator.java            EDIT  construct PythonLanguageSupport directly
│   └── plugin/PythonLanguageModule.java        ADD   register PythonScannerRuleDefinition and PythonCheckRegistrar
├── go/
│   ├── pom.xml                                 EDIT  declare sonar-go-plugin
│   ├── src/main/resources/META-INF/cryptography/language.properties  ADD
│   ├── engine/language/go/                     MOVE from engine
│   ├── plugin/GoAggregator.java                EDIT  construct GoLanguageSupport directly
│   └── plugin/GoLanguageModule.java            ADD   register GoScannerRuleDefinition and CryptoGoSensor
└── csharp/
    ├── pom.xml                                 EDIT  declare cbomkit-csharp-parser and antlr4-runtime
    ├── src/main/resources/META-INF/cryptography/language.properties  ADD
    ├── engine/language/csharp/                 MOVE from engine
    ├── plugin/CSharpAggregator.java            EDIT  construct CSharpLanguageSupport directly
    └── plugin/CSharpLanguageModule.java        ADD   register CSharpScannerRuleDefinition and CryptoCSharpSensor
```

Cross-file replay is optional.
`ArgSnapshot<T>` already requires a `DetachedLocation` compatible with the
language's tree type.

## How Maven dependencies become registered checks

### Registration contract

The maintainer of each language module writes and commits its own
`src/main/resources/META-INF/cryptography/language.properties`. Maven copies
the file into the module's JAR at `META-INF/cryptography/language.properties`.
The active Maven profiles select the language modules. During `generate-sources`,
`sonar-cryptography-plugin/src/build/assemble-languages.groovy` reads the file
from each selected module and generates Java code that calls its registration
class's public no-argument constructor. If that class moves or changes name,
update `registrationClass` in the same module's `language.properties`.

```text
LanguageRegistration (sonar-cryptography-plugin/src/main/java/com/ibm/plugin/LanguageRegistration.java)
  ruleDefinitions: List<Class<?>>                // registered for every selected language
  scannerIfAvailable: Supplier<Optional<ScannerRegistration>>

ScannerRegistration (sonar-cryptography-plugin/src/main/java/com/ibm/plugin/ScannerRegistration.java)
  extensions: List<Class<?>>                      // registrars and sensors for an available analyzer
  findings: Supplier<List<INode>>                 // read the current scan's findings
  clearScanState: Runnable                        // reset the language's aggregator
  heapStats: Supplier<Optional<CallContextStats>> // read on demand; empty for languages without stats
```

Both records are package-private and belong to the plugin. Each language
provides a plain adapter with the public methods shown below. Loading the
adapter and retrieving its rule definitions must work without the scanner
analyzer API. Keep analyzer-dependent class references and callback bindings
inside the supplier, after the availability check. A selected language that
ships with its parser, such as Go or C#, always supplies a scanner registration.
The `output` module handles findings and CBOM output.

### Java from source to plugin JAR

Create `java/src/main/resources/META-INF/cryptography/language.properties`.

```properties
id=java
registrationClass=com.ibm.plugin.JavaLanguageModule
sonarLanguageKeys=java,jsp
scannerProbeClass=org.sonar.plugins.java.api.CheckRegistrar
requiredPluginKey=java
requiredPluginVersionProperty=sonar.java.version
```

The script uses `id` to identify the language and reject duplicates. It uses
`registrationClass` as the fully qualified class name in the generated Java code
and adds the comma-separated `sonarLanguageKeys` to the plugin manifest.

Java and Python declare all three analyzer fields. Python uses
`org.sonar.plugins.python.api.PythonCustomRuleRepository` for the probe, `python`
for the plugin key, and `sonar.python.version` for the version property. Go and
C# omit these fields. The probe checks the scanner classpath. The plugin key and
version property determine the server installation requirement.

`JavaLanguageModule` supplies the Java rule definition separately from
`JavaCheckRegistrar` and `JavaDetachedIssueSensor`. The sensor reports
cross-file issues at their original locations. The adapter reads and clears
findings through `JavaAggregator`.

```java
package com.ibm.plugin;

import com.ibm.engine.callstack.CallContextStats;
import com.ibm.mapper.model.INode;
import java.util.List;
import java.util.Optional;

public final class JavaLanguageModule {
    public List<Class<?>> ruleDefinitions() {
        return List.of(JavaScannerRuleDefinition.class);
    }

    public List<Class<?>> scannerExtensions() {
        return List.of(JavaCheckRegistrar.class, JavaDetachedIssueSensor.class);
    }

    public List<INode> getDetectedNodes() {
        return JavaAggregator.getDetectedNodes();
    }

    public void reset() {
        JavaAggregator.reset();
    }

    public Optional<CallContextStats> callContextStats() {
        return Optional.of(JavaAggregator.getLanguageSupport().callContextStats());
    }
}
```

For `mvn clean package -Passemble,java`, the script writes
`com/ibm/plugin/GeneratedLanguageModules.java` under
`sonar-cryptography-plugin/target/generated-sources/languages/`. Its Java-only
registration list looks like this. Sonar packaging writes
`Plugin-RequiredForLanguages: java,jsp` and
`Plugin-RequirePlugins: java:8.22.0.41895` to `META-INF/MANIFEST.MF` in the
installable plugin JAR when that is the configured Java analyzer version.

```java
package com.ibm.plugin;

import java.util.List;
import java.util.Optional;

final class GeneratedLanguageModules {
    private static final JavaLanguageModule JAVA = new JavaLanguageModule();

    static final List<LanguageRegistration> MODULES =
            List.of(
                    new LanguageRegistration(
                            JAVA.ruleDefinitions(), GeneratedLanguageModules::javaScannerIfAvailable));

    private static Optional<ScannerRegistration> javaScannerIfAvailable() {
        // Check the scanner classpath before resolving Java extensions or callbacks.
        if (!ScannerAnalyzers.isLoadable("org.sonar.plugins.java.api.CheckRegistrar")) {
            return Optional.empty();
        }

        // Bind the available extensions and scan-state operations together.
        return Optional.of(
                new ScannerRegistration(
                        JAVA.scannerExtensions(),
                        JAVA::getDetectedNodes,
                        JAVA::reset,
                        JAVA::callContextStats));
    }
}
```

Expose the class-loading check from #580 as the package-private
`ScannerAnalyzers.isLoadable(String)` helper. Probe by name with the plugin's
classloader without initializing the API class. Treat a missing class or a
linkage error as an unavailable analyzer.

### Maven configuration and assembly script

In `sonar-cryptography-plugin/pom.xml`, declare the plugin's shared dependencies
(`com.ibm:engine`, `com.ibm:mapper`, and `com.ibm:output`) outside the language
profiles. Bind the published GMavenPlus `execute` goal to `generate-sources`
and declare Groovy as a build-plugin dependency. This runs the script with
access to the current Maven project. Remove the literal
`<requiredForLanguages>` and `<requirePlugins>` entries so Sonar packaging
reads the properties the script sets.
[GMavenPlus execute goal](https://groovy.github.io/GMavenPlus/execute-mojo.html)

```text
assemble-languages.groovy (sonar-cryptography-plugin/src/build/assemble-languages.groovy)
  selected = direct language-module dependencies of the active profiles, in effective POM order
  if assemble is active and selected is empty: fail and list the available language profiles
  for each selected dependency:
    read META-INF/cryptography/language.properties from its resolved JAR or reactor classes directory
    fail if language.properties is missing or lacks id, registrationClass or sonarLanguageKeys
    fail on a duplicate language ID
    require analyzer fields to be supplied together and fail if the Maven version property is missing or empty
    emit a LanguageRegistration with rule definitions and a lazy scanner supplier
    if the language declares a scanner probe, emit the check inside the supplier before it creates the scanner registration
  write GeneratedLanguageModules.java and add its source root to the Maven project
  set project property sonar.requiredForLanguages to the distinct SonarQube keys, joined with commas
  set project property sonar.requirePlugins to the selected server analyzer key:version pairs, joined with commas
```

### Files that consume the generated list

These files are under `sonar-cryptography-plugin/src/main/java/com/ibm/plugin/`.

```text
CryptographyPlugin (CryptographyPlugin.java)
  define(context):
    context.addExtensions(Configuration.getPropertyDefinitions())
    for each registration in GeneratedLanguageModules.MODULES:
      context.addExtensions(registration.ruleDefinitions())
      if registration.scannerIfAvailable().get() is present:
        context.addExtensions(the scanner registration's extensions)
    context.addExtension(OutputFileJob.class)

OutputFileJob (OutputFileJob.java)
  modules: List<LanguageRegistration>
  public OutputFileJob() uses GeneratedLanguageModules.MODULES
  package-private OutputFileJob(modules) uses the supplied list for tests
  execute(context):
    resolve the scanner suppliers and collect the present registrations
    pass the configured output factory and available scanner registrations to ScannerManager

ScannerManager (ScannerManager.java)
  public constructor(outputFileFactory): use the available scanner registrations from the generated list
  package-private constructor(outputFileFactory, scanners: List<ScannerRegistration>)
  getAggregatedNodes(): List<INode>          // combine scanner.findings().get() for CBOM and statistics
  heapAttribution(): HeapAttributionSummary  // count nodes and calls where scanner.heapStats().get() is present
  reset(): void
    for each scanner in scanners: scanner.clearScanState().run()
```

In the same module's `src/test/java/com/ibm/plugin/`, update `ScannerManagerTest.java`
and `OutputFileJobTest.java` to supply test modules so these tests also run in
builds that omit Java. Extend `MissingAnalyzerTest.java` from #580 to load the
generated list with Java and Python present and absent in all four combinations.
Check that rule definitions remain registered for the selected languages,
that scanner extensions follow analyzer availability, and that findings, heap
statistics, and reset work with either or both analyzers absent. Verify the
packaged registration classes and both manifest headers in CI, including a
C#-only JAR with no `Plugin-RequirePlugins` header.

## Library support for `sonar-cryptography-lib`

After plugin assembly is in place, build `sonar-cryptography-lib` with Java,
Python, and C#. The library builds all three detection modules and their shared
modules in the same reactor. Pin the Java and Python analyzers for this build
so the language modules compile against the same versions the library bundles.

### Branch and release strategy

Develop both artifacts on `main`. Use short-lived branches off `main` for
features and fixes, including compatibility fixes for the older analyzers.
For changes to detectors, shared modules, or packaging, run the regular plugin
build and the library compile and smoke checks in CI before merging.

Build both release candidates from the same commit on `main` in separate
clean Maven invocations. Once the release checks pass, tag that commit and
publish the verified artifacts.

### 1. Pin the library analyzers in the parent POM

Define a `sonar-cryptography-lib` profile in the root `pom.xml` with
`sonar.java.version=8.6.0.37351` and `sonar.python.version=4.23.0.17664`. The
language modules and the assembly inherit those versions when the profile
is active. The regular plugin build uses its server analyzer versions and runs
the detection suites. [Maven profile inheritance](https://maven.apache.org/guides/introduction/introduction-to-profiles.html#profile-inheritance)

### 2. Assemble the library in the existing plugin module

Add a profile with the same ID to `sonar-cryptography-plugin/pom.xml`. Declare
`com.ibm:java`, `com.ibm:python`, and `com.ibm:csharp` at `${project.version}`
so the assembly uses the modules built in that reactor. The assembly script
reads `language.properties` from all three modules. Add runtime dependencies
on `sonar-java-plugin` and `sonar-python-plugin` using the pinned version
properties from the parent profile so Shade includes both analyzers.

From the repository root, run
`mvn clean package -Psonar-cryptography-lib -Dmaven.test.skip=true`.
The library build compiles against the older analyzer APIs. Run the packaged
smoke check below to verify that those analyzers load and run.

Maven profiles can select dependencies and configure packaging plugins. The
module's artifact ID stays `sonar-cryptography-plugin`. In the library profile,
set the existing Maven Shade Plugin's `outputFile` to
`${project.build.directory}/sonar-cryptography-lib-${project.version}.jar` to bundle
the selected languages and analyzers in a separate JAR. Disable Shade
minimization for the library so downstream tools can load the bundled analyzers'
parsers and sensors.
[Maven build profiles](https://maven.apache.org/guides/introduction/introduction-to-profiles.html#profiles-in-poms) ·
[Shade outputFile](https://maven.apache.org/plugins/maven-shade-plugin/shade-mojo.html#outputFile)

Generate `sonar-cryptography-plugin/target/sonar-cryptography-lib.pom` with the
library coordinates `com.ibm:sonar-cryptography-lib:${project.version}` and any
dependencies consumers must supply.

### 3. Verify the packaged library before release

1. Build the library profile and record the source revision and resolved
   analyzer versions. Stage the candidate JAR and generated publication POM
   in a test Maven repository.
2. Resolve `com.ibm:sonar-cryptography-lib` from that repository in a separate
   `cbomkit-lib` checkout and compile the consumer. Use the candidate library
   as the source of the bundled analyzers. Smoke-test a scan for Java, Python,
   and C# and verify that each scan completes successfully.
3. After the consumer checks pass, publish the verified JAR and POM together
   with `deploy:deploy-file`. [Maven file deployment](https://maven.apache.org/plugins/maven-deploy-plugin/deploy-file-mojo.html#pomFile)

## Appendix — Proposal to bring `cbomkit-lib` into this repository

Add a `sonar-cryptography-lib/` Maven JAR module and move the standalone
indexing and scanning code, tests, and fixtures from `cbomkit-lib` into it. Keep
the public `org.pqca` packages so callers can retain their imports. The module
would use the language and shared modules from the same reactor, bundle the
analyzers pinned by the parent library profile, and publish
`com.ibm:sonar-cryptography-lib` from this repository. [Current library sources](https://github.com/cbomkit/cbomkit-lib/tree/8fbc617afa7fcf90838c68e56a9710f76b1c839d/src)

- Move or share the scan-state reset logic so the standalone module can reset
  the aggregators through its language and shared dependencies. The current
  scanner calls `ScannerManager` from the plugin module. [Current reset call](https://github.com/cbomkit/cbomkit-lib/blob/8fbc617afa7fcf90838c68e56a9710f76b1c839d/src/main/java/org/pqca/scanning/ScannerService.java#L134-L144)
- Adapt the standalone Java scanner to the pinned sonar-java 8.6 API. Its
  current `JavaFrontend` call passes telemetry. Use the six-parameter 8.6
  constructor and verify the moved scanner compiles and completes a scan.
  [Current Java scanner](https://github.com/cbomkit/cbomkit-lib/blob/8fbc617afa7fcf90838c68e56a9710f76b1c839d/src/main/java/org/pqca/scanning/java/JavaScannerService.java#L156-L166)
- Provide a Go-enabled library selection for consumers of the existing Go
  scanner alongside the Java, Python, and C# default.
  [Current Go scanner](https://github.com/cbomkit/cbomkit-lib/blob/8fbc617afa7fcf90838c68e56a9710f76b1c839d/src/main/java/org/pqca/scanning/go/GoScannerService.java)

Use one PR here to add the module and stage its JAR and POM. Use a second PR
in the CBOMkit application to switch its dependency and Maven repository and
smoke-test scans against the staged artifact. Publish the verified release
before merging the consumer switch. Once consumers have migrated, archive the
separate `cbomkit-lib` repository and keep its existing releases available.
[CBOMkit's current dependency](https://github.com/cbomkit/cbomkit/blob/06c56e5ac857d90fd8caa0ee41aff52dc04e3087/pom.xml#L175-L179)
