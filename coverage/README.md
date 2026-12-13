# Rule coverage

This directory measures how much of each supported library's public API the
detection rules recognize. It holds the rule manifest exporter, the scope
profiles, and the committed coverage baseline. [cribrate](https://github.com/cbomkit/cribrate),
a separate CLI, compares the exported rules with the API of each library release.

```text
coverage/
  export-rule-manifest.py      Exports a language module's rules as a JSON manifest
  rule-manifest-exporter/      JVM entry point the export script runs
  profiles/                    One scope profile per measured library API
  check-rule-coverage.sh       Exports the rules and compares them with the baseline
  baseline.json                Coverage of every profile release, generated
```

## Coverage check

The [Rule coverage](../.github/workflows/rule-coverage.yml) workflow measures
every profile at every release in its `reviewedVersions` and compares the result
with `baseline.json`. Each scored implementation has entry points, such as
constructors and factories, and the baseline records which of them a rule covers.

| Change | Meaning | Fails the check |
| --- | --- | --- |
| lost | Covered in the baseline, still in scope, no longer covered | yes |
| gained | In scope and uncovered in the baseline, covered now | no |
| scope added or removed | Entered or left a profile's scope | no |

A profile edit that brings new types into scope lowers the percentage without
failing, and excluding a type raises it without counting as a gain. A profile or
release added to or removed from the suite is reported but does not fail either.
The job summary lists every lost and gained entry point.

- **Pull requests** fail when they lose coverage. The measured baseline and the
  comparison are uploaded as the `rule-coverage` artifact.
- **Pushes to main** check the same way. When the measured baseline differs,
  the workflow opens a pull request, `chore(coverage): record rule coverage`,
  from the branch `chore/record-rule-coverage`. Later runs update that pull
  request, and close it once main records the same coverage. The workflow opened
  it, so its checks wait until a maintainer selects **Approve workflows to run**.
  Until it is merged, pull requests are compared with the previous baseline.

To accept an intended loss, such as a rule removed on purpose, record it in the
pull request: run `coverage/check-rule-coverage.sh --update` and commit
`baseline.json`, or commit the `baseline.json` from the artifact. The loss is
then visible in the baseline diff and reviewed with the rule change.

`baseline.json` holds no timestamps or revisions, so unchanged coverage rewrites
identical bytes. Each scored type is one line, so its diff shows exactly which
entry points changed. Never edit it by hand. If two pull requests both change it,
resolve the conflict by rerunning `coverage/check-rule-coverage.sh --update`.

The workflow pins cribrate, Go, and the JDK, because the Go release that builds
cribrate and the measured JDK affect the inspected APIs. A local `--update` with
other versions can differ from CI, so prefer the baseline from the artifact.
Bump each version in a pull request of its own and commit the baseline its
artifact holds, so a measurement change appears as its own diff.

## Measure coverage

`check-rule-coverage.sh` exports the rules of every language module and runs
`cribrate check`. It needs JDK 21, Maven, Python 3, and cribrate on `PATH` (or
`CRIBRATE=/path/to/cribrate`). Its exit status is 0 when the check passes, 1
when coverage was lost, and 2 when the check could not run.

```sh
go install github.com/cbomkit/cribrate@v0.1.0
coverage/check-rule-coverage.sh                    # the pull request check
coverage/check-rule-coverage.sh --update           # record coverage in baseline.json
coverage/check-rule-coverage.sh --reports target/coverage-reports   # full gap reports
```

`--reports` writes each measurement's full report with its gaps. To measure a
single release, export the rules and use `cribrate measure`:

```sh
python3 coverage/export-rule-manifest.py --module java --output target/rule-manifests/java.json
cribrate measure --rules target/rule-manifests/java.json \
  --profile coverage/profiles/bc-lightweight.json --version 1.85.2 \
  --output target/bcprov-1.85.2.json
```

cribrate downloads each library release and caches it in `~/.cache/cribrate`.
The `jca`, `ssl`, and `random` profiles measure the running JDK, so their
release `21` requires JDK 21 (`JAVA_HOME`).

## Scope profiles

A profile selects the part of a library's API that the rules are expected to
recognize: packages, crypto contracts, creation APIs, and reviewed exclusions. It
names the library by its `@LibraryVersions` id, which selects the rules a scan
runs for that library, and it declares the artifact to inspect. A profile of a
platform, such as the JDK or the Go standard library, names its platform id
(`jdk`, `servlet`, `jax-rs`, `go`, `dotnet`, `dotnet-framework`, `windows`), and
its `--version` is the platform release, e.g. `1.24` for Go or `8` for .NET. It
selects that platform's rule sets within their ranges, plus every other
platform's, as the engine does for `sonar.cryptoScanner.libraries=go@1.24`.

| Profile | Manifest | Library | Artifact | Reviewed releases |
| --- | --- | --- | --- | --- |
| `bc-lightweight.json` | java | `bcprov` | `org.bouncycastle:bcprov-jdk18on` | 1.81, 1.82, 1.83, 1.84, 1.85.2 |
| `dcm4che.json` | java | `dcm4che` | `org.dcm4che:dcm4che-net` (dcm4che repository) | 5.36.0 |
| `auth-nimbus-jose-jwt.json` | java | `nimbus-jose-jwt` | `com.nimbusds:nimbus-jose-jwt` | 10.11.1 |
| `auth-java-jwt.json` | java | `java-jwt` | `com.auth0:java-jwt` | 4.6.2 |
| `auth-jjwt.json` | java | `jjwt` | `io.jsonwebtoken:jjwt-api` | 0.13.0 |
| `jca.json` | java | `jdk` | JDK `java.base` | 21 |
| `ssl.json` | java | `jdk` | JDK `java.base` | 21 |
| `random.json` | java | `jdk` | JDK `java.base` | 21 |
| `pyca-cryptography.json` | python | `cryptography` | PyPI `cryptography` | 46.0.3 |
| `go-std-crypto.json` | go | `go` | Go standard library | 1.27.5 |
| `go-x-crypto.json` | go | `golang.org/x/crypto` | `golang.org/x/crypto` | v0.45.0 |
| `dotnet-crypto.json` | csharp | `dotnet` | NuGet `Microsoft.NETCore.App.Ref` | 11.0.1 |
| `dotnet-tls.json` | csharp | `dotnet` | NuGet `Microsoft.NETCore.App.Ref` | 11.0.1 |
| `mailkit.json` | csharp | `mailkit` | NuGet `MailKit` | 4.8.0 |
| `npgsql.json` | csharp | `npgsql` | NuGet `Npgsql` | 10.0.0 |
| `fo-dicom.json` | csharp | `fo-dicom` | NuGet `fo-dicom` | 5.2.6 |

The `jca`, `ssl`, and `random` profiles select the same platform rules and differ
only in scope, as do `dotnet-crypto` and `dotnet-tls`. The C# OpenSSL and
Schannel rules detect native APIs called through P/Invoke, which have no managed
artifact to inspect, so they have no profile.

### Review a new library release

A profile's decisions describe a library's public API, which changes between
releases. Before adding a release to `reviewedVersions`, list the decisions it
needs:

```sh
cribrate review --rules target/rule-manifests/java.json \
  --profile coverage/profiles/bc-lightweight.json --version 1.86
```

`review` lists new public types without a decision, selected and excluded types
the release no longer contains, and listed methods it no longer declares. Bound
each changed decision with `since` or `until`, the half-open release range
`[since, until)` that `@LibraryVersions` also uses, so earlier releases keep
their scope. Rerun until no drift remains, then add the release.

```json
"excludedTypes": {
  "org.bouncycastle.crypto.kems.mlkem.MLKEMEngine": {"reason": "Internal engine", "since": "1.84"}
}
```

When a pull request adds rules for a new library, add a profile for it with
the reviewed release, so its coverage is measured too.

## Export detection rules

```sh
python3 coverage/export-rule-manifest.py --module java --output target/java-rule-manifest.json
```

The command compiles the selected language module with Maven, obtains its
classpath, and invokes `RuleManifestExporter.main`. It writes the instantiated
rule graph, library catalogue, per-library entry rules, and detector revision to
a JSON manifest.

The selected module determines its complete detection registry automatically.
Omitting `--library` exports all registered module entry rules and their
receiver/parameter dependencies. To export a single library, supply the id
its rule sets declare in `@LibraryVersions`, e.g. `bcprov`, `cryptography` or
the platform `jdk`. For example, these commands select Bouncy Castle and
Python's pyca/cryptography library.

```sh
python3 coverage/export-rule-manifest.py --module java --library bcprov \
  --output target/bcprov-rule-manifest.json
python3 coverage/export-rule-manifest.py --module python --library cryptography \
  --output target/cryptography-rule-manifest.json
```

`--project /path/to/checkout` selects another detector checkout as the build
input. The output records that checkout's revision and working-copy state.
Normal library measurement uses a saved manifest and runs independently of
Maven and this checkout.

The rule-manifest schema is maintained by cribrate under
`schemas/rule-manifest.schema.json`, with schema ID
`urn:cbomkit:cribrate:rule-manifest:1`. cribrate validates the export before
measuring coverage.

```sh
cribrate validate rule-manifest target/java-rule-manifest.json
```

The manifest also contains a `libraries` catalogue and a `libraryRoots`
mapping, which group the entry rules by the library their declaring rule set
names in `@LibraryVersions`. cribrate ignores both and selects rules by their
rule-set tags, described under [Library releases](#library-releases). A filtered
export retains dependencies that belong to another library.

Known artifact metadata is provided for Bouncy Castle and pyca/cryptography.
Other libraries are exported with null artifact coordinates. For a filtered
export, optional `--adapter`, `--ecosystem`, and `--artifact` flags can supply
that metadata. Metadata overrides require `--library`.

### Library releases

Each rule records the rule set that declares it in `declaringRuleSet`, as
reported by `RuleSets.declaringRuleSet`. `ruleSets` lists every declaring set,
each with the library or platform its `@LibraryVersions` names, whether it is a
platform, and its half-open release range `[since, until)` under `versions`,
with a missing bound written as `null`:

```json
{
  "id": "com.ibm.plugin.rules.detection.bc.cipherparameters.BcMLKEMKeyParameters",
  "versions": {"library": "bcprov", "platform": false, "since": "1.79", "until": "1.86", "note": "..."}
},
{
  "id": "com.ibm.plugin.rules.detection.gocrypto.GoCryptoMLKEM",
  "versions": {"library": "go", "platform": true, "since": "1.24", "until": null, "note": "added"}
}
```

This is the information the engine uses for `sonar.cryptoScanner.libraries`. A
library's set runs only if its library is listed with a release in its range. A
platform's set (JCA, Go's standard library, .NET) runs unless its platform is
listed with a release outside its range: with `bcprov@1.81` the JCA rules run, and
with `go@1.22` the Go 1.24 rules do not. A consumer can therefore reproduce the
rules a scan runs for any set of releases.

Platform sets are written with `"platform": true`. cribrate releases that predate
the flag read every set with `versions` as a library's and reject the field, so
this export needs a cribrate that knows it.
