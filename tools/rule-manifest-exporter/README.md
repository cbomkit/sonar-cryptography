# Export detection rules

Run the explicit exporter from the detector checkout with JDK 21+ and Python 3.

```sh
python3 tools/export-rule-manifest.py --module java --output target/java-rule-manifest.json
```

The command compiles the selected language module with Maven, obtains its
classpath, and invokes `RuleManifestExporter.main`. It writes the instantiated
rule graph, library catalogue, per-library entry rules, and detector revision to
a JSON manifest. The target library is inventoried by the separate
[cribrate](https://github.com/cbomkit/cribrate) CLI.

The selected module determines its complete detection registry automatically.
Omitting `--library` exports all registered module entry rules and their
receiver/parameter dependencies. To export a single library, supply the id
its rule sets declare in `@LibraryVersions`, e.g. `bcprov`, `cryptography` or
the platform `jdk`. For example, these commands select Bouncy Castle and
Python's pyca/cryptography library.

```sh
python3 tools/export-rule-manifest.py --module java --library bcprov \
  --output target/bcprov-rule-manifest.json
python3 tools/export-rule-manifest.py --module python --library cryptography \
  --output target/cryptography-rule-manifest.json
```

`--project /path/to/checkout` selects another detector checkout as the build
input. The output records that checkout's revision and working-copy state.
Normal library measurement uses a saved manifest and runs independently of
Maven and this checkout.

The rule-manifest schema is maintained by the independent `cribrate` project
under `schemas/rule-manifest.schema.json`, with schema ID
`urn:cbomkit:cribrate:rule-manifest:1`. cribrate validates the export before
measuring coverage.

```sh
/path/to/cribrate/bin/cribrate validate rule-manifest target/java-rule-manifest.json
```

The manifest also contains a `libraries` catalogue and a `libraryRoots`
mapping, which group the entry rules by the library their declaring rule set
names in `@LibraryVersions`. cribrate ignores both and selects rules by their
rule-set tags, described under [Library releases](#library-releases). A filtered
export retains dependencies that belong to another library.

Known artifact metadata is provided for Bouncy Castle and pyca/cryptography.
Other libraries are exported with null artifact coordinates. For a filtered export, optional
`--adapter`, `--ecosystem`, and `--artifact` flags can supply that metadata.
Metadata overrides require `--library`.

## Library releases

Each rule records the rule set that declares it in `declaringRuleSet`, as
reported by `RuleSets.declaringRuleSet`. `ruleSets` lists every declaring set.
A set tagged with `@LibraryVersions` carries its library id and half-open release
range `[since, until)` under `versions`, with a missing bound written as `null`:

```json
{
  "id": "com.ibm.plugin.rules.detection.bc.cipherparameters.BcMLKEMKeyParameters",
  "versions": {"library": "bcprov", "since": "1.79", "until": "1.86", "note": "..."}
}
```

A set without `versions` is a platform set, such as JCA, which its
`@LibraryVersions` marks with `platform = true`. This is the information the
engine uses for `sonar.cryptoScanner.libraries`: with `bcprov@1.81`, a rule runs
if its set is a platform set or names `bcprov` with a range containing 1.81. A
consumer can therefore reproduce the rules a scan runs for any library release.
The exporter fails for a platform set with bounds, which the manifest cannot
express.
