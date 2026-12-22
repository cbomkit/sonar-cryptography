# ADR — Build the Sonar Cryptography plugin and standalone library

**Status** — Proposed

## Why change the plugin build?

`sonar-cryptography-plugin/pom.xml` declares four language dependencies and
lists their SonarQube manifest keys. `CryptographyPlugin` and `ScannerManager`
also name the languages directly. A single build-time selection should control
which modules the JAR contains, which checks SonarQube registers, and which
findings reach the cryptography bill of materials (CBOM).

The default plugin and the standalone library support Java, Python, and C#.
Both offer a source build that explicitly selects Go. The standalone
`sonar-cryptography-lib` replaces `cbomkit-lib`.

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
| `java`, `python`, `go`, `csharp`, `cpp` | Each profile adds its language module as a direct dependency. |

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

### Analyzer compatibility

Use the Java and Python analyzers installed in SonarQube. Register rule
definitions for every selected language. Load each language's
scanner extensions and access its scan state only when its analyzer is
available. That lets the default plugin scan a C# project when the scanner
loads neither Java nor Python. Generate `Plugin-RequirePlugins` from the
selected languages to declare the analyzer versions required on the server.
[#580](https://github.com/cbomkit/sonar-cryptography/pull/580)

The Java and Python detection modules use public Sonar APIs and compile and
test against the minimum supported server versions. These are sonar-java
`8.22.0.41895` and sonar-python `5.14.2.29072` on `main`. Generate
`Plugin-RequirePlugins` from the same Maven version properties and also test
against sonar-python `5.31.0.36502`. [#580](https://github.com/cbomkit/sonar-cryptography/pull/580) ·
[#587](https://github.com/cbomkit/sonar-cryptography/pull/587)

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
├── pom.xml                                     EDIT  manage analyzer versions without inheriting the dependencies
├── engine/
│   ├── pom.xml                                 EDIT  move the C# parser and ANTLR runtime with the C# detector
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

### Analyzer dependency ownership

Move the inherited SonarJava, SonarPython, and SonarGo entries from the root
`<dependencies>` into `<dependencyManagement>`. Keep their version properties
and the existing SonarJava exclusion in the root POM. Declare each dependency
where it is used.

| Module | Analyzer dependency | Scope in the language module |
| --- | --- | --- |
| `java` | `sonar-java-plugin` | `provided`, supplied by SonarQube |
| `python` | `sonar-python-plugin` | `provided`, supplied by SonarQube |
| `go` | `sonar-go-plugin` | `compile`, bundled when a plugin build selects Go |
| `csharp` | `cbomkit-csharp-parser` and `antlr4-runtime` | `compile`, bundled when C# is selected |
| `cpp` | `cxx-squid`, `cxx-squid-bridge`, and `sslr-core` from sonar-cxx | `provided`, supplied by the sonar-cxx plugin installed in SonarQube |

Move the Python, Go, and C# detectors out of `engine` in the same changes that
move their dependencies. The shared modules should compile without any
language analyzer. Declare JSR 305 annotations explicitly for modules that
currently get them through the analyzer classpath.

Declare Java and Python analyzers with test scope in the plugin profiles that
select those languages, including the default `plugin` profile. The plugin
tests use the analyzers to exercise both their presence and their absence.
The standalone library declares its own bundled analyzer dependencies using
the pinned versions from its build profile.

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
  buildDetectionRules: Runnable                   // build the rule sets, so their library ids are known
```

Both records are package-private and belong to the plugin. Each language
provides a plain adapter with the public methods shown below. Loading the
adapter and retrieving its rule definitions must work without the scanner
analyzer API. The generated supplier calls the adapter's `isScannerAvailable()`
before binding analyzer-dependent classes and callbacks. An adapter for a
language that ships its parser, such as Go or C#, returns `true`. The `output`
module handles findings and CBOM output.

### Java from source to plugin JAR

Create `java/src/main/resources/META-INF/cryptography/language.properties`.

```properties
id=java
registrationClass=com.ibm.plugin.JavaLanguageModule
sonarLanguageKeys=java,jsp
requiredPluginKey=java
requiredPluginVersionProperty=sonar.java.version
```

The script uses `id` to identify the language and reject duplicates. It uses
`registrationClass` as the fully qualified class name in the generated Java code
and adds the comma-separated `sonarLanguageKeys` to the plugin manifest.

The plugin key and version property determine the server installation
requirement. Python declares `python` and `sonar.python.version` for these two
fields. Go and C# omit them because the plugin bundles their parsers.

C/C++ declares `cxx` and `sonar.cxx.plugin.version`, the first sonar-cxx release
with the API its checks use, and also `basePlugin=cxx`. Java and Python checks
use only their analyzer's exported `api` package. The C/C++ checks use
sonar-cxx's parser, symbol table, and check classes, which SonarQube shares
only with a plugin that names sonar-cxx as its base plugin. The script sets
`sonar.basePlugin`, so the manifest records `Plugin-Base: cxx`, and SonarQube
loads the plugin in sonar-cxx's classloader. SonarQube then ignores the whole
plugin while sonar-cxx is not installed, so the default `plugin` profile does
not select C/C++. The script rejects a `basePlugin` that is not also the
required plugin, and a selection that names two base plugins.

`JavaLanguageModule` supplies the Java rule definition separately from
`JavaCheckRegistrar` and `JavaDetachedIssueSensor`. The sensor reports
cross-file issues at their original locations. The adapter reads and clears
findings through `JavaAggregator`.

```java
package com.ibm.plugin;

import com.ibm.engine.callstack.CallContextStats;
import com.ibm.engine.language.ScannerAnalyzers;
import com.ibm.engine.rule.RuleSets;
import com.ibm.mapper.model.INode;
import com.ibm.plugin.rules.detection.JavaDetectionRules;
import java.util.List;
import java.util.Optional;

public final class JavaLanguageModule {
    public List<Class<?>> ruleDefinitions() {
        return List.of(JavaScannerRuleDefinition.class);
    }

    public boolean isScannerAvailable() {
        return ScannerAnalyzers.isLoadable(
                "org.sonar.plugins.java.api.CheckRegistrar",
                JavaLanguageModule.class.getClassLoader());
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

    public void buildDetectionRules() {
        RuleSets.rulesOf(JavaDetectionRules.class);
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
import javax.annotation.Nonnull;

final class GeneratedLanguageModules {
    static final List<LanguageRegistration> MODULES = List.of(register(new JavaLanguageModule()));

    private GeneratedLanguageModules() {}

    @Nonnull
    private static LanguageRegistration register(@Nonnull JavaLanguageModule module) {
        return new LanguageRegistration(
                module.ruleDefinitions(),
                () -> {
                    // Let the language adapter check availability before binding scanner callbacks.
                    if (!module.isScannerAvailable()) {
                        return Optional.empty();
                    }

                    return Optional.of(
                            new ScannerRegistration(
                                    module.scannerExtensions(),
                                    module::getDetectedNodes,
                                    module::reset,
                                    module::callContextStats,
                                    module::buildDetectionRules));
                });
    }
}
```

Java and Python keep their probes in their adapters. Python checks for
`org.sonar.plugins.python.api.PythonCustomRuleRepository`. Both adapters use
`ScannerAnalyzers.isLoadable(String, ClassLoader)` in `engine` to probe by name
with their own classloader without initializing the class. A missing class or a
linkage error means the analyzer is unavailable.

### Maven configuration and assembly script

In `sonar-cryptography-plugin/pom.xml`, declare the plugin's shared dependencies
(`com.ibm:engine`, `com.ibm:mapper`, and `com.ibm:output`) outside the language
profiles. Bind the published GMavenPlus `execute` goal to `generate-sources`
and declare Groovy as a build-plugin dependency. This runs the script with
access to the current Maven project. Remove the literal
`<requiredForLanguages>` and `<requirePlugins>` entries so Sonar packaging
reads the properties the script sets.
[GMavenPlus execute goal](https://groovy.github.io/GMavenPlus/execute-mojo.html)

Language profiles in the plugin POM select dependencies. When the `go` profile
is active, the Go module prepares the analyzer's source archives and notices in
an attached redistribution JAR. The Go profile includes that JAR alongside the
detector, and Shade combines them into the plugin JAR.

Keep each language's third-party notices in its own artifact at
`META-INF/THIRD-PARTY-NOTICES.txt`. Store supporting license files under
`META-INF/third-party/` in paths specific to their components. Shade appends the
notices from the packaged artifacts into one file in the plugin and standalone
library JARs.

```text
assemble-languages.groovy (sonar-cryptography-plugin/src/build/assemble-languages.groovy)
  selected = direct language-module dependencies of the active profiles, in effective POM order
  if assemble is active and selected is empty: fail and list the available language profiles
  for each selected dependency:
    read META-INF/cryptography/language.properties from its resolved JAR or reactor classes directory
    fail if language.properties is missing or lacks id, registrationClass or sonarLanguageKeys
    fail on a duplicate language ID
    require the server plugin key and version property together and fail if the Maven version property is missing or empty
    if basePlugin is set: fail unless it is the module's required plugin, or if the selection has another base plugin
    emit a LanguageRegistration with rule definitions and a lazy supplier that calls isScannerAvailable before creating the scanner registration
  write GeneratedLanguageModules.java and add its source root to the Maven project
  set project property sonar.requiredForLanguages to the distinct SonarQube keys, joined with commas
  set project property sonar.requirePlugins to the selected server analyzer key:version pairs, joined with commas
  set project property sonar.basePlugin to the selected base plugin, if any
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
builds that omit Java. Move `JavaFileCheckRegistrarTest.java` to the `java`
module with the Java analyzer dependency it uses. Extend `MissingAnalyzerTest.java`
from #580 to load the generated list with Java and Python present and absent in
all four combinations when both languages are selected.
Check that rule definitions remain registered for the selected languages,
that scanner extensions follow analyzer availability, and that findings, heap
statistics, and reset work with either or both analyzers absent.

## Library support for `sonar-cryptography-lib`

### Move the standalone scanning API into its own module

Add a `sonar-cryptography-lib/` Maven JAR module and publish it as
`com.ibm:sonar-cryptography-lib:${project.version}`. Move the standalone indexing
and scanning code for Java, Python, and C# from `org.pqca:cbomkit-lib`, along with
its shared models, errors, tests, and fixtures. Keep the public `org.pqca`
packages and signatures for the migrated API, with the following exceptions.
The [CLI migration notes](../../sonar-cryptography-lib/README.md#migrating-progress-and-repository-metadata)
cover the removal of client progress events and the Action's metadata helper. The
[standalone language adapters ADR](standalone-language-adapters.md) replaces this
decision for `ProjectModule`, `IScannerService.scan` and `IndexingService.index()`
from 2.1.0. The `go` profile selects
the standalone Go indexer, scanner, tests, and analyzer dependencies together.
[CBOMkit library sources](https://github.com/cbomkit/cbomkit-lib/tree/8fbc617afa7fcf90838c68e56a9710f76b1c839d/src)

After the language modules own their detection code, build the library against
`com.ibm:java`, `com.ibm:python`, `com.ibm:csharp`, `com.ibm:go`, or `com.ibm:cpp` according to
the selected profiles, plus the shared modules in the same reactor. Let each
standalone scanner reset its aggregator through those
modules so it can drop its dependency on the plugin's `ScannerManager`.
[Current reset call](https://github.com/cbomkit/cbomkit-lib/blob/8fbc617afa7fcf90838c68e56a9710f76b1c839d/src/main/java/org/pqca/scanning/ScannerService.java#L134-L144)

### Build and package the library

Add the library module to the reactor through a `sonar-cryptography-lib` profile
in the root POM. In that profile, set `sonar.java.version=8.6.0.37351` and
`sonar.python.version=4.23.0.17664`. The library and its language modules inherit
these versions so the compile-time analyzer APIs match the bundled runtime.
Adapt the standalone Java scanner to the six-argument `JavaFrontend` constructor
in sonar-java 8.6, which predates the telemetry argument.
[Maven profile inheritance](https://maven.apache.org/guides/introduction/introduction-to-profiles.html#profile-inheritance) ·
[Java frontend in sonar-java 8.6](https://github.com/SonarSource/sonar-java/blob/8.6.0.37351/java-frontend/src/main/java/org/sonar/java/JavaFrontend.java)

The default `library` profile selects Java, Python and C#. To choose languages
explicitly, use `assemble` with any of `java`, `python`, `csharp`, `go`, `cpp`.
For example, `-Psonar-cryptography-lib,assemble,java,python,csharp,cpp` adds C/C++
to the default selection. Each language contributes its
file rules, scanner, deprecated indexer, tests, and analyzer dependencies. The
assembly script filters the standard Java source directories and appends the
selected language IDs to the custom JAR filename. It also generates the
`GeneratedLanguageAdapters` registry behind `LanguageAdapter.bundled()`, which
needs `org.pqca.scanning.<id>.<Prefix>Files` and
`org.pqca.scanning.<id>.<Prefix>ScannerService(File)` for each language. Custom
library profiles skip Maven deployment.

In `sonar-cryptography-lib/pom.xml`, include the pinned analyzer frontends in
the dependencies that Shade bundles. Disable minimization so the parsers and
sensors remain loadable. Include the pinned releases' licenses, notices, and
Maven frontend source JARs. Link the complete upstream source archives in the
distribution notices. Publish the shaded library JAR with Shade's reduced POM
so consumers can resolve the external runtime dependencies.
[Maven Shade configuration](https://maven.apache.org/plugins/maven-shade-plugin/shade-mojo.html)

For C/C++, `CppFiles` accepts sources and headers under the `cxx` language key,
and the deprecated `CppIndexService` walk skips `test`, `tests` and `CMakeFiles`
directories by default.
`CppScannerService` runs the inventory rule with sonar-cxx's AST scanner per
module. The library shades `cxx-squid`, `cxx-squid-bridge`, `sslr-core` and
`sslr-xpath` from JitPack. The SonarQube plugin instead gets these classes from
the server's installed sonar-cxx plugin.

### Verify both builds in this repository

Use the default plugin build as the main integration check. Run it from the
repository root so Maven compiles the plugin, generated registration code,
language modules, and shared APIs in the same reactor and runs the existing tests.

```sh
mvn clean package
```

Build the standalone library from the same commit in a separate Maven invocation
to check that the migrated API compiles with the pinned analyzers and passes the
indexing and scanning tests for Java, Python, and C#.

```sh
mvn clean verify -Psonar-cryptography-lib -pl sonar-cryptography-lib -am
```

Check that the default shaded JAR contains the migrated `org.pqca` API and that
the JAR and its runtime dependency tree exclude Go, sonar-cxx and the installable
SonarQube plugin. Verify the optional languages separately:

```sh
mvn clean verify -Psonar-cryptography-lib,assemble,go -pl sonar-cryptography-lib -am
mvn clean verify -Psonar-cryptography-lib,assemble,cpp -pl sonar-cryptography-lib -am
```

The Go build exercises standalone indexing and package scanning and includes
the SonarGo redistribution notices and sources. The release workflow deploys
the standard library with its consumer POM. The default reactor deploys the
shared modules with their normal analyzer versions.
