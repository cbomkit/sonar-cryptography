# ADR — Scan files from a caller's checkout walk

**Status** — Proposed

## Why add language adapters?

CBOMkit already walks each checkout once. That walk applies `.cbomkitignore`
and `--ignore`, skips symbolic links and includes tests by default. To scan
the sources it finds, CBOMkit currently duplicates the library's file rules,
builds Sonar `InputFile`s itself and looks up `org.pqca.indexing.<lang>.<Prefix>IndexService`
by reflection ([#832](https://github.com/cbomkit/sonar-cryptography/issues/832),
[cbomkit#479](https://github.com/cbomkit/cbomkit/issues/479)).

The library should own file recognition, decoding and analyzer setup for every
language it bundles, while the caller keeps control over which files are
scanned and how they are grouped. A caller should not need Sonar types or
class names to do this.

## What do callers use?

`LanguageAdapter.bundled()` returns an unmodifiable map from `Language` to an
adapter, holding exactly the languages selected when the library was built.
Each adapter answers two questions during the caller's walk and scans what the
caller selected:

| Method | Contract |
| --- | --- |
| `accepts(Path)` | Checks the file name only, without touching the disk. Tests and supporting files such as `go.mod` and Java's `.jar` and `.zip` are accepted. |
| `isModule(Path)` | Checks the directory for the language's build markers. Callers cache it per directory. |
| `scan(root, modules, collector[, libraries])` | Scans exactly the supplied `SourceModule`s and passes each finding to `collector`. An optional library selection limits the rules to the given releases. |

`SourceModule(Path directory, List<Path> files)` holds absolute paths. The
caller assigns each file to the nearest module, or to the checkout root.
Scanners use the same record, so `IScannerService.scan(List<SourceModule>)`
and the adapter share one validation and decoding path in `ScannerService`.

Before any analyzer runs, a scan checks the whole selection and reads every
source. It rejects relative paths, modules outside the checkout or listed twice,
files outside their module or listed twice, and names the language does not
accept. A missing selected file or an unreadable source raises `IOException`.
No finding is delivered for a selection that fails, so callers never see a
partial report. Java archives are checked separately and skipped with a warning
when unusable (see below).

When the collector throws, every language stops before its next module, cleans
up its analyzer state and rethrows the collector's exception.

## How do builds stay language-specific?

`src/build/assemble-languages.groovy` generates `GeneratedLanguageAdapters` for
the selected profiles. For each language id it registers
`new PathLanguageAdapter(new org.pqca.scanning.<id>.<Prefix>Files(), org.pqca.scanning.<id>.<Prefix>ScannerService::new)`.
A new language profile therefore needs a public no-argument `<Prefix>Files`
and a public `<Prefix>ScannerService(File)` constructor in its
`org.pqca.scanning.<id>` package. Each selection writes to its own
generated-sources directory.

The `*Files` classes live in the scanning packages, so the deprecated indexers
depend on scanning and not the other way round. Retiring the indexers will not
move a public type.

## What does Java resolve types from?

A Java scan resolves types from the JDK, the sources selected for the same
module and the archives selected anywhere in the scan. Each module is parsed in
its own batch, so the caller's grouping decides which sources see each other.
The scan never adds the checkout itself to the classpath, because the analyzer
would then read files the caller excluded and follow links out of the checkout.
A selected class in a JDK package does not hide the JDK's own types.

Archives come from the checkout and are untrusted. The scanner skips, with a
warning:

- a path containing the platform's classpath separator, `\`, `[` or `]`, which
  the compiler would split, turn into a directory separator or read as access
  rules;
- `rt.jar`, `android.jar` or a name ending in `jrt-fs.jar`, which SonarJava or
  the compiler treat as a replacement for the running JDK;
- an archive that cannot be read, has a class (or a directory entry named like
  one) larger than 64 MiB, or whose classes inflate to more than 1 GiB in total.
  Sizes are measured by inflating, since an archive's directory can misstate
  them, and the check runs before the scan blocks other Java scans.

`JavaScannerService` now scans unbuilt sources by default and logs a warning
when it has no build artifacts. In 2.0.x the default required a build.
`setRequireBuild(true)` restores that. CBOMkit already disables the
requirement, and the adapter cannot configure the scanner, so the default
matches the adapter's behavior.

## How does this affect existing users?

This is a source-incompatible change, released as 2.1.0. It replaces the
decision in the [assembly ADR](language-module-assembly.md) to keep the
migrated `org.pqca` signatures for `ProjectModule`, `IScannerService.scan` and
`IndexingService.index()`:

- `org.pqca.indexing.ProjectModule` is removed. `SourceModule` replaces it in
  both `scan` methods and in `index()`.
- Both `scan` methods throw `IOException`.
- Files outside the scanner's project directory are rejected instead of
  keeping absolute evidence paths.
- `JavaScannerService` no longer requires a build by default.
- `IndexingService` and `ScannerService` take a `LanguageFiles`, and the
  protected members tied to Sonar inputs are gone.

`IndexingService` and the five language indexers are deprecated since 2.1.0,
not removed. They keep their walk and default exclusions, and skip unreadable
files with a warning. They can be retired once CBOMkit has moved to the
adapters. [Migrating from `ProjectModule`](../../sonar-cryptography-lib/README.md#migrating-from-projectmodule)
lists each change and its replacement.

## Which alternatives were considered?

- **Keep `ProjectModule` with a bridge.** `scan(List<ProjectModule>)` and
  `scan(List<SourceModule>)` have the same erasure, so the new entry point
  would need a different name, and the library would keep a second input path
  that accepts prebuilt Sonar inputs. CBOMkit is the only known consumer and
  migrates in lockstep, so the bridge would only defer the break.
- **Let callers keep building `InputFile`s.** This keeps Sonar types in the
  caller and duplicates decoding and keying, which is what #832 removes.
- **Publish the file rules as data.** Extension lists cannot express Java's
  "build file and `src`" module rule or C#'s project file named after its
  directory, so the adapter answers through methods instead.

## How is the work split?

1. This change: adapters, `SourceModule`, shared validation and decoding, the
   Java classpath limits and the deprecated indexers.
2. CBOMkit migrates its checkout scan to `LanguageAdapter.bundled()`.
3. A later release removes the deprecated indexers.

CI builds and tests the default, Go-only, C/C++-only and all-language library
selections on every pull request.
