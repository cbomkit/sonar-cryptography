package org.pqca.indexing;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assumptions.assumeThat;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.pqca.errors.Diagnostic;
import org.pqca.errors.Severity;
import org.pqca.scanning.Language;

class IndexerTest {
  @TempDir Path root;

  private void write(String... paths) throws IOException {
    for (String path : paths) {
      final Path file = root.resolve(path);
      Files.createDirectories(file.getParent());
      Files.writeString(file, "x\n");
    }
  }

  private static Map<String, List<String>> filesByModule(ProjectIndex index) {
    return index.modules().stream().collect(Collectors.toMap(SourceModule::identifier,
        m
        -> m.files()
            .stream()
            .map(f -> SourceFilter.normalizedPathString(f.path()))
            .sorted()
            .toList()));
  }

  @Test
  void skipsTestsAndIgnoredDirectoriesButNotLookalikes() throws IOException {
    write("app.py", "test_app.py", "conftest.py", "pkg/core.py", "pkg/tests/test_core.py",
        "unittests/helper.py", ".venv/lib/site.py", "venv/lib/site.py", "node_modules/x/y.py",
        "README.md", "docs/guide.md");
    final ProjectIndex index =
        Indexer.index(root, Set.of(Language.PYTHON), SourceFilter.defaults());
    assertThat(filesByModule(index))
        .containsExactly(Map.entry("", List.of("app.py", "pkg/core.py", "unittests/helper.py")));
    assertThat(index.diagnostics()).isEmpty();
  }

  @Test
  void skipsFilesGeneratedByCMake() throws IOException {
    write("CMakeLists.txt", "main.c", "build/CMakeFiles/3.31/CompilerIdC/CMakeCCompilerId.c");
    final ProjectIndex index = Indexer.index(root, Set.of(Language.CPP), SourceFilter.defaults());
    assertThat(filesByModule(index)).isEqualTo(Map.of("", List.of("main.c")));
    assertThat(index.modules().get(0).buildFile()).isEqualTo("CMakeLists.txt");
  }

  @Test
  void includeTestsKeepsThem() throws IOException {
    write("app.py", "test_app.py");
    final ProjectIndex index = Indexer.index(
        root, Set.of(Language.PYTHON), SourceFilter.builder().includeTests(true).build());
    assertThat(index.fileCount()).isEqualTo(2);
  }

  @Test
  void assignsFilesToDeepestModuleAndKeepsOrphans() throws IOException {
    write("go.mod", "main.go", "tools/go.mod", "tools/gen.go", "tools/sub/more.go", "x/a.go",
        "y/b.go");
    final ProjectIndex index = Indexer.index(root, Set.of(Language.GO), SourceFilter.defaults());
    assertThat(filesByModule(index))
        .isEqualTo(Map.of("", List.of("go.mod", "main.go", "x/a.go", "y/b.go"), "tools",
            List.of("tools/gen.go", "tools/go.mod", "tools/sub/more.go")));
    assertThat(index.modules()).extracting(SourceModule::buildFile).containsOnly("go.mod");
  }

  @Test
  void withoutBuildFilesEveryDirectoryIsIndexed() throws IOException {
    write("x/a.go", "y/b.go", "c.go");
    final ProjectIndex index = Indexer.index(root, Set.of(Language.GO), SourceFilter.defaults());
    assertThat(filesByModule(index)).isEqualTo(Map.of("", List.of("c.go", "x/a.go", "y/b.go")));
    assertThat(index.modules().get(0).buildFile()).isNull();
  }

  @Test
  void indexesAllLanguagesInOneWalk() throws IOException {
    write("A.java", "a.py", "a.go", "A.cs", "a.c", "notes.txt");
    final ProjectIndex index =
        Indexer.index(root, EnumSet.allOf(Language.class), SourceFilter.defaults());
    assertThat(index.modules())
        .extracting(SourceModule::language)
        .containsExactlyInAnyOrder(Language.values());
  }

  @Test
  void excludesArePathBasedAndCaseSensitive() throws IOException {
    write("gen/A.java", "Gen/B.java", "src/C.java", "src/D.java", "out/E.java");
    final ProjectIndex index = Indexer.index(root, Set.of(Language.JAVA),
        SourceFilter.builder()
            .exclude("^gen/")
            .exclude("glob:**/D.java")
            .exclude("glob:out")
            .build());
    assertThat(filesByModule(index)).isEqualTo(Map.of("", List.of("Gen/B.java", "src/C.java")));
  }

  @Test
  void scopeLimitsTheWalkButPathsStayRootRelative() throws IOException {
    write("a/one.py", "b/two.py");
    final ProjectIndex index =
        Indexer.index(root, Path.of("b"), Set.of(Language.PYTHON), SourceFilter.defaults());
    assertThat(filesByModule(index)).isEqualTo(Map.of("b", List.of("b/two.py")));
  }

  @Test
  void doesNotFollowSymlinksSoCyclesAreHarmless() throws IOException {
    write("a/x.py");
    Files.createSymbolicLink(root.resolve("a/loop"), root);
    Files.createSymbolicLink(root.resolve("a/y.py"), root.resolve("a/x.py"));
    final ProjectIndex index =
        Indexer.index(root, Set.of(Language.PYTHON), SourceFilter.defaults());
    assertThat(index.fileCount()).isEqualTo(1);
    assertThat(index.diagnostics())
        .extracting(Diagnostic::kind, Diagnostic::severity)
        .containsExactly(
            org.assertj.core.groups.Tuple.tuple(Diagnostic.Kind.SYMLINK_SKIPPED, Severity.INFO));
  }

  @Test
  void unreadableDirectoryIsADiagnosticNotAFailure() throws IOException {
    assumeThat(System.getProperty("user.name")).isNotEqualTo("root");
    write("ok.py", "locked/secret.py");
    final Path locked = root.resolve("locked");
    Files.setPosixFilePermissions(locked, PosixFilePermissions.fromString("---------"));
    try {
      final ProjectIndex index =
          Indexer.index(root, Set.of(Language.PYTHON), SourceFilter.defaults());
      assertThat(index.fileCount()).isEqualTo(1);
      assertThat(index.diagnostics()).singleElement().satisfies(d -> {
        assertThat(d.kind()).isEqualTo(Diagnostic.Kind.WALK_ERROR);
        assertThat(d.path()).isEqualTo(Path.of("locked"));
      });
    } finally {
      Files.setPosixFilePermissions(locked, PosixFilePermissions.fromString("rwx------"));
    }
  }

  @Test
  void missingRootIsAnErrorDiagnostic() {
    final ProjectIndex index =
        Indexer.index(root.resolve("nope"), Set.of(Language.PYTHON), SourceFilter.defaults());
    assertThat(index.modules()).isEmpty();
    assertThat(index.diagnostics())
        .extracting(Diagnostic::kind, Diagnostic::severity)
        .containsExactly(
            org.assertj.core.groups.Tuple.tuple(Diagnostic.Kind.ROOT_UNREADABLE, Severity.ERROR));
  }

  @Test
  void javaModulesNeedASourceDirectory() throws IOException {
    write("pom.xml", "core/pom.xml", "core/src/main/java/A.java", "docs/pom.xml", "docs/B.java");
    final ProjectIndex index = Indexer.index(root, Set.of(Language.JAVA), SourceFilter.defaults());
    assertThat(index.modules()
                   .stream()
                   .collect(Collectors.toMap(SourceModule::identifier, Function.identity()))
                   .keySet())
        .containsExactlyInAnyOrder("core", "");
  }

  @Test
  void scopeMustStayBelowTheRoot() {
    for (Path scope : List.of(Path.of("../other"), root.toAbsolutePath())) {
      assertThatThrownBy(
          () -> Indexer.index(root, scope, Set.of(Language.PYTHON), SourceFilter.defaults()))
          .isInstanceOf(IllegalArgumentException.class);
    }
  }

  @Test
  void ignoredDirectoriesCanBeReplacedButHiddenOnesStayIgnored() throws IOException {
    write("vendor/a.go", "gen/b.go", ".hidden/c.go", "d.go");
    final ProjectIndex index = Indexer.index(root, Set.of(Language.GO),
        SourceFilter.builder().ignoredDirectories(Set.of("gen")).build());
    assertThat(filesByModule(index)).isEqualTo(Map.of("", List.of("d.go", "vendor/a.go")));
  }

  @Test
  void rootMayBeASymbolicLink() throws IOException {
    write("src/pkg/x.py");
    final Path link = Files.createSymbolicLink(root.resolve("link"), root.resolve("src"));

    final ProjectIndex index =
        Indexer.index(link, Set.of(Language.PYTHON), SourceFilter.defaults());

    assertThat(index.root()).isEqualTo(link.toAbsolutePath());
    assertThat(index.modules(Language.PYTHON))
        .flatMap(SourceModule::files)
        .extracting(SourceFile::path)
        .containsExactly(Path.of("pkg/x.py"));
    assertThat(index.diagnostics()).isEmpty();
  }

  @Test
  void goModWithoutSourcesIsNotAModule() throws IOException {
    write("go.mod", "b/go.mod", "b/b.go");

    final ProjectIndex index = Indexer.index(root, Set.of(Language.GO), SourceFilter.defaults());

    assertThat(filesByModule(index)).containsOnlyKeys("b");
  }
}
