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
- **Pushes to main** check the same way. Their job summary lists coverage gained
  since `baseline.json` was last recorded.

The workflow does not commit the baseline. Record a change in the pull request
that makes it: run `coverage/check-rule-coverage.sh --update` and commit
`baseline.json`, or commit the `baseline.json` from the pull request's
`rule-coverage` artifact. Gained coverage is protected only once it is recorded;
until then, a later pull request may lose it again without failing.

To accept an intended loss, such as a rule removed on purpose, record it the same
way. The loss is then visible in the baseline diff and reviewed with the rule
change.

`baseline.json` holds no timestamps or revisions, so unchanged coverage rewrites
identical bytes. Each scored type is one line, so its diff shows exactly which
entry points changed. Never edit it by hand. If two pull requests both change it,
resolve the conflict by rerunning `coverage/check-rule-coverage.sh --update`.

The workflow pins cribrate, Go, and the JDKs, because the Go release that builds
cribrate and the measured JDKs affect the inspected APIs. A local `--update` with
other versions can differ from CI, so prefer the baseline from the artifact.
Bump each version in a pull request of its own and commit the baseline its
artifact holds, so a measurement change appears as its own diff.

## Measure coverage

`check-rule-coverage.sh` exports the rules of every language module and runs
`cribrate check`. It needs JDK 21, Maven, Python 3, and cribrate on `PATH` (or
`CRIBRATE=/path/to/cribrate`), plus JDK 17 and 25 in `JAVA_HOME_17` and
`JAVA_HOME_25` for the JDK profiles. Its exit status is 0 when the check passes, 1
when coverage was lost, and 2 when the check could not run.

```sh
go install github.com/cbomkit/cribrate@v0.1.6
coverage/check-rule-coverage.sh                    # the pull request check
coverage/check-rule-coverage.sh --update           # record coverage in baseline.json
coverage/check-rule-coverage.sh --reports target/coverage-reports   # full gap reports
```

`--reports` writes each measurement's full report with its gaps. To measure a
single release, export the rules and use `cribrate measure`:

```sh
python3 coverage/export-rule-manifest.py --module java --output target/rule-manifests/java.json
cribrate measure --rules target/rule-manifests/java.json \
  --profile coverage/profiles/bc-lightweight.json --version 1.87 \
  --output target/bcprov-1.87.json
```

cribrate downloads each library release and caches it in `~/.cache/cribrate`.
The `jca`, `ssl`, and `random` profiles measure one JDK per release: cribrate
takes the JDK for release `17` from `JAVA_HOME_17` (or `JAVA_HOME_17_X64`, as
`actions/setup-java` sets it), and falls back to `JAVA_HOME`.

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
| `bc-lightweight.json` | java | `bcprov` | `org.bouncycastle:bcprov-jdk18on` | 1.81 to 1.87 |
| `dcm4che.json` | java | `dcm4che` | `org.dcm4che:dcm4che-net` (dcm4che repository) | 5.36.0 |
| `auth-nimbus-jose-jwt.json` | java | `nimbus-jose-jwt` | `com.nimbusds:nimbus-jose-jwt` | 10.11 |
| `auth-java-jwt.json` | java | `java-jwt` | `com.auth0:java-jwt` | 4.6.0 |
| `auth-jjwt.json` | java | `jjwt` | `io.jsonwebtoken:jjwt-api` | 0.13.0 |
| `jca.json` | java | `jdk` | JDK `java.base` | 17, 21, 25 |
| `ssl.json` | java | `jdk` | JDK `java.base` | 17, 21, 25 |
| `random.json` | java | `jdk` | JDK `java.base` | 17, 21, 25 |
| `pyca-cryptography.json` | python | `cryptography` | PyPI `cryptography` | 46.0.0 to 51.0.0 |
| `pycryptodome.json` | python | `pycryptodome` | PyPI `pycryptodome` | 3.2.1 to 4.8.0 |
| `pydicom.json` | python | `pydicom` | PyPI `pydicom` | 1.0.1 to 3.0.0 |
| `pynetdicom.json` | python | `pynetdicom` | PyPI `pynetdicom` | 1.0.0 to 3.0.0 |
| `go-std-crypto.json` | go | `go` | Go standard library | 1.24.0 to 1.27.0 |
| `go-x-crypto.json` | go | `golang.org/x/crypto` | `golang.org/x/crypto` | v0.45.0 to v0.61.0 |
| `dotnet-crypto.json` | csharp | `dotnet` | NuGet `Microsoft.NETCore.App.Ref` | 8.0.0 to 11.0.0 |
| `dotnet-tls.json` | csharp | `dotnet` | NuGet `Microsoft.NETCore.App.Ref` | 8.0.0 to 11.0.0 |
| `mailkit.json` | csharp | `mailkit` | NuGet `MailKit` | 4.8.0 to 5.1.0 |
| `npgsql.json` | csharp | `npgsql` | NuGet `Npgsql` | 10.0.0, 11.0.0 |
| `fo-dicom.json` | csharp | `fo-dicom` | NuGet `fo-dicom` | 5.2.0 |
| `openssl-crypto.json` | cpp | `openssl` | OpenSSL source release (libcrypto) | 1.1.0, 1.1.0l, 1.1.1, 1.1.1w, 3.0.0 to 3.6.0 |

A profile lists the first release cribrate can inspect in each release line,
such as `1.86` for Bouncy Castle, `1.27.0` for Go, or `11.0.0` for .NET. Later
patch releases rarely change the public API. The lines run from the oldest
one the rules are bounded at, such as Go 1.24 and .NET 8, to the newest. The
JDK profiles measure the LTS releases 17, 21, and 25 instead, since each needs
its own JDK.

The `jca`, `ssl`, and `random` profiles select the same platform rules and differ
only in scope, as do `dotnet-crypto` and `dotnet-tls`. The C# OpenSSL and
Schannel rules detect native APIs called through P/Invoke, which have no managed
artifact to inspect, so they have no profile.

`openssl-crypto.json` measures the C/C++ rules against OpenSSL's source release.
Its scope is libcrypto's cryptography API, not the functions the rules already
recognize: every function and callable macro of `evp.h`, `kdf.h`, `rand.h`,
`hpke.h`, the public-key headers and the legacy digest, cipher and MAC headers,
matched by name and argument count. The notes list the reviewed exclusions, such
as lifecycle, accessors, introspection, method tables and serialisation, which
state no cryptographic choice. Entry points carry the releases that declare them,
so each release is measured against its own API. The profile measures the first
and last release of the 1.1.0 and 1.1.1 lines, because the rules are bounded at
1.1.0, 1.1.1 and 3.0, and the first release of each 3.x line. cribrate cannot
read OpenSSL 4.x yet ([cbomkit/cribrate#21](https://github.com/cbomkit/cribrate/issues/21)).

### PyCryptodome

The [profile](profiles/pycryptodome.json) measures the `Crypto` API of
`pycryptodome`. The same rules also cover `Cryptodome` from `pycryptodomex`.
Use the [upstream changelog](https://github.com/Legrandin/pycryptodome/blob/v4.8.0/Changelog.rst)
and release sources to check `@LibraryVersions` bounds. The measured API can
differ from the runtime API:

- The oldest rule bound is 3.2. PyPI only offers a source archive with Python 2
  syntax for 3.2, so the profile starts at the first Python 3 wheel, 3.2.1.
  The first release available on PyPI for the 3.10 line is 3.10.1.
- `Crypto.Random.get_random_bytes` is an external alias of `os.urandom` with
  no local signature. Before 3.5.0, `MD5.new` and `SHA1.new` are assigned
  dynamically. The profile only scores factories with an inspectable signature.
- Open-ended `**kwargs` can leave a named-argument match in review, such as
  `pss.new` in 3.x. The 3.15 and 3.16 EdDSA stubs declare `mode` as `bytes`,
  although the implementation expects the string `"rfc8032"`.

### Python DICOM

The [pydicom profile](profiles/pydicom.json) starts at 1.0.1, the first PyPI
wheel in the 1.0 line. It counts
[`generate_uid`](https://pydicom.github.io/pydicom/stable/reference/generated/pydicom.uid.generate_uid.html)
once across its different paths. The rule reports SHA-512 only on the hashing
path: `prefix=None` selects a UUID since 1.3, and omitted or `None` entropy
sources select a random suffix since 3.0. An empty list still hashes the empty
string.

Since 2.1, the profile also counts three SHA-256 helpers in
[`pydicom.data.download`](https://github.com/pydicom/pydicom/blob/v3.0.0/src/pydicom/data/download.py):
`calculate_file_hash`, `data_file_hash_check` and `data_path_with_download`
(`check_hash=True` by default). The rules miss all three. `get_cached_filehash`
only reads a stored checksum, so it does not count.

The [pynetdicom profile](profiles/pynetdicom.json) counts methods on
[`pynetdicom.ae.ApplicationEntity`](https://pydicom.github.io/pynetdicom/stable/reference/generated/pynetdicom.ae.ApplicationEntity.html)
once, including its `AE` alias.
The rules cover `associate`, `start_server` (added in 1.2) and `make_server`
(added in 1.5). The uncovered `start` method was deprecated in 1.2 and removed
in 1.3. The score measures method recognition; TLS detection additionally
requires a recognizable SSL context.

Since 1.2, the profile also counts four uncovered calls in
[`pynetdicom.transport`](https://pydicom.github.io/pynetdicom/stable/reference/transport.html).
`AssociationServer` and `ThreadedAssociationServer` both accept an `ssl_context`
at construction. `AssociationSocket.connect` and `AssociationServer.get_request`
wrap the client and server sockets when TLS is configured. Cribrate measures
calls, so assignments to `AssociationSocket.tls_args` and
`AssociationServer.ssl_context` are outside the score.

### Review a new library release

A profile's decisions describe a library's public API, which changes between
releases. Before adding a release to `reviewedVersions`, list the decisions it
needs:

```sh
cribrate review --rules target/rule-manifests/java.json \
  --profile coverage/profiles/bc-lightweight.json --version 1.88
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
rule graph, the rule sets with their `@LibraryVersions` tags, and the detector
revision to a JSON manifest.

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

cribrate selects rules by their rule-set tags, described under
[Library releases](#library-releases). A filtered export retains dependencies
that belong to another library. The manifest names no artifacts: each library's
artifact is declared once, by its scope profile in `profiles/`.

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
