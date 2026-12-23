# ADR - Unify source scanning and indexing, with errors on incomplete scan

**Status** - Proposed

## Motivation: Limitations in the current implementation

_The "landscape" of CBOMKit has shifted drastically since issues were opened, so some of this is carrying over from wishlist items or bugs that aren't relevant or are not maintained anymore_

The `LanguageAdapter` of #833 gives a caller which already walks the "checkout" something to use, but `cbomkit-action` relies on APIs deprecated in that PR, and needs a replacement.

- There is a lack of a built-in walk for users of the library, the only option being the newly deprecated `IndexingService`; this means that each language is going to rewalk the tree, and each language progressively bloats memory as each language keeps a whole tree in memory
- Further, if the module is shared one language will write `cbom_<module>.json` as will the next, overwriting results
- Default exclusions are regularly expressions without a clear contextual usage, so Python will skip `latest.py` and `unittests/` while scanning `pkgs/test_foo.py`
- Scan results don't report "lost" files (unreadable/parseable), when it can report them for at least some cases, so callers of the API also can't distinguish between success and failure
- Failure handling is not unified, e.x. Python bails on a parse failure, C# and Go continue
- The adapter restricts the tree and doesn't attempt to look in places like class directories and the like; this is arguably acceptable

### Failure Handling
Error classes aren't handled in a unified way; for example a parse failure with Python will bail the scan while Go/C# continue.

## Proposed Scanner Architecture

The library should offer a generic `scan` method and walk the tree once but use the languages it knows about, which avoids most of the cases above.

```java
ScanResult result = CbomScanner.scan(ScanRequest.builder(repository)
        .languages(Language.PYTHON, Language.CSHARP)
        .libraries("cryptography@44.0.0")
        .build());
result.cbom().write(repository.resolve("cbom.json"));
result.diagnosticsOfLevelAtLeast(Severity.WARNING).forEach(d -> d.log.warn(d.describe()));

public ScanResult scan(request : Request) {
  index = Indexer.index(
      root, scope, languages, filter); // indexes first to avoid re-walking, no symlinks
  ScanResult res = new ScanResult(req);
  for (Language lng : request.languages) {
    if (!LanguageAdapter.bundled().contains(lng)) {
      throw LANGUAGE_NOT_BUNDLED;
    }
    for (SourceModule mod : lng.analyze().modules()) {
      try {
        // read/decode/analyze
      } catch (UnreadableException exc) {
        // report error
      }
    }
  }
  return ScanResult(cbom, stats, modules, diagnosticInfo);
}
```

### Package/Module Responsibilities

- LanguageFiles: recognizing language's files and specifically the module they're in
- SourceModule: Grouping data for a recognized module, which the indexer groups by language
- LanguageAdapter: stores bundled/built-in languages
- InputFileFactory: Decodes the files (not parse but general cleanup)
- Consumer<List<INode>>: Still the same but it bails on a throw
- ScanRequest: Accepts options like `setOptions` does currently for CBOM metadata

The SourceFilter should ignore hidden _directories_, and then tests would be opted-into, and general exclusions match against the deepest module outward to avoid overly broad exclusions.

### Memory Usage

While scanning medium-to-large open source repositories to test, I found that resetting the memory and having a shared index significantly reduced memory to make repositories (especially monolithic ones) actually scannable:

(rough figures)
`pyca/cryptography` -> 232MB heap / 160 MB heap (after/with state reset)
`pyca/cryptography` duplicated 40 times in a directory -> >2GB heap / 160MB heap
`Caddy`: 144 MB / 144 MB

## Cleaner Failure Communication

### Architecture Sketch (for cbomkit-action)

```
Main.run(env)
  config = ActionConfig.fromEnv(env)
  classpath = JavaClassPath
  result = CbomScanner.scan(request)
```

Should have enough information to exit with consistent codes for various errors on common things like unparsed files/nothing scanned/etc.

## File Changes

```text
sonar-cryptography-lib/src/main/java/org/pqca/
├── errors/
│   ├── Diagnostic.java, Severity.java          ADD
├── indexing/
│   ├── Indexer.java, ProjectIndex.java         ADD   one walk
│   ├── SourceFilter.java, LanguageRules.java   ADD   exclusions and test detection
│   └── IndexingService.java, <lang>/           KEEP  deprecated since 2.1.0
└── scanning/
    ├── CbomScanner.java                        ADD   entry point
    ├── ScanRequest, ScanResult, ScanStats      ADD
    ├── JavaClasspath, BuildToolCaches          ADD
    ├── CBOM.java                               EDIT  add write(Path)
    ├── Language.java                           EDIT  add fileExtensions() and sonarKey()
    ├── ScannerService.java                     EDIT  diagnostics path, one module at a time
    ├── <lang>/<Prefix>ScannerService.java      EDIT  report parse and check failures
    ├── cpp/CppFiles.java                       EDIT  take extensions from Language
    └── LanguageAdapter, SourceModule           KEEP

```

## Alternative Suggestions:

- **cbomkit-action (which is effectively a proxy for 'a library user') stops using deprecated approach and calls adapter**: Each caller needs its own test detection, exclusion logic, dependency discovery and lookup, and lacks diagnostic info; this mostly offloads this
- **Fix indexers**: This would reverse #833 and we still do a walk per language
- **Return diagnostic from adapter**: Without a unified view this is _better_ but still ultimately results in duplicated noise and the risk thereof
- **`CbomScanner` gets its own scanners/modules/etc.**: Non-breaking but duplicates effort
