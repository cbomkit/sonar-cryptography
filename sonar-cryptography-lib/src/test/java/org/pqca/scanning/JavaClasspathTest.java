package org.pqca.scanning;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assumptions.assumeThat;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.pqca.errors.Diagnostic;
import org.pqca.errors.Severity;

class JavaClasspathTest {
  @TempDir Path dir;

  private Path touch(String path) throws IOException {
    final Path file = dir.resolve(path);
    Files.createDirectories(file.getParent());
    Files.writeString(file, "");
    return file;
  }

  @Test
  void resolvesConcreteJarsAndClassDirectories() throws IOException {
    final Path a = touch("libs/a.jar");
    final Path b = touch("libs/nested/b.zip");
    touch("libs/readme.txt");
    touch("libs/.hidden/c.jar");
    Files.createDirectories(dir.resolve("app/target/classes/org"));
    Files.createDirectories(dir.resolve("lib/build/classes/java/main"));
    final JavaClasspath.Resolution resolution =
        JavaClasspath.builder().jars(dir.resolve("libs")).classDirectoriesBelow(dir).resolve();
    assertThat(resolution.classpath().jars()).containsExactly(a, b);
    assertThat(resolution.classpath().classDirectories())
        .containsExactlyInAnyOrder(
            dir.resolve("app/target/classes"), dir.resolve("lib/build/classes/java/main"));
    assertThat(resolution.diagnostics()).isEmpty();
  }

  @Test
  void globsAreRelativeToTheirRoot() throws IOException {
    final Path a = touch("lib/a.jar");
    touch("other/b.jar");
    assertThat(JavaClasspath.builder().jars(dir, "lib/*.jar").resolve().classpath().jars())
        .containsExactly(a);
  }

  @Test
  void missingLocationsAreDiagnosticsNotFailures() {
    final JavaClasspath.Resolution resolution = JavaClasspath.builder()
                                                    .optionalJars(dir.resolve("no-m2"))
                                                    .jars(dir.resolve("no-jars"))
                                                    .resolve();
    assertThat(resolution.classpath().isEmpty()).isTrue();
    assertThat(resolution.diagnostics())
        .extracting(Diagnostic::severity)
        .containsExactly(Severity.INFO, Severity.WARNING);
    assertThat(resolution.diagnostics())
        .allMatch(d -> d.kind() == Diagnostic.Kind.CLASSPATH_ROOT_MISSING);
  }

  @Test
  void aSingleArchiveCanBeARoot() throws IOException {
    final Path a = touch("a.jar");
    assertThat(JavaClasspath.builder().jars(a).resolve().classpath().jars()).containsExactly(a);
  }

  @Test
  void buildToolCachesComeFromTheEnvironment() {
    assertThat(BuildToolCaches.jarLocations(Map.of("HOME", "/h")))
        .containsExactly(
            Path.of("/h/.m2/repository"), Path.of("/h/.gradle/caches/modules-2/files-2.1"));
    assertThat(BuildToolCaches.jarLocations(Map.of("HOME", "/h", "MAVEN_OPTS",
                   "-Xmx1g -Dmaven.repo.local=\"/r e p o\"", "GRADLE_USER_HOME", "/g")))
        .containsExactly(Path.of("/r e p o"), Path.of("/g/caches/modules-2/files-2.1"));
    assertThat(BuildToolCaches.jarLocations(Map.of("HOME", "/homeless-shelter"))).isEmpty();
    assertThat(BuildToolCaches.jarLocations(Map.of())).isEmpty();
  }

  @Test
  void mavenArgsTakePrecedenceOverMavenOpts() {
    assertThat(BuildToolCaches.jarLocations(Map.of("MAVEN_ARGS", "-Dmaven.repo.local='/a r g s' -B",
                   "MAVEN_OPTS", "-Dmaven.repo.local=/opts")))
        .containsExactly(Path.of("/a r g s"));
  }

  @Test
  void unreadableDirectoriesBelowARootAreDiagnostics() throws IOException {
    assumeThat(System.getProperty("user.name")).isNotEqualTo("root");
    final Path a = touch("libs/a.jar");
    final Path locked = Files.createDirectories(dir.resolve("libs/locked"));
    Files.setPosixFilePermissions(locked, PosixFilePermissions.fromString("---------"));
    try {
      final JavaClasspath.Resolution resolution =
          JavaClasspath.builder().jars(dir.resolve("libs")).resolve();
      assertThat(resolution.classpath().jars()).containsExactly(a);
      assertThat(resolution.diagnostics()).singleElement().satisfies(d -> {
        assertThat(d.kind()).isEqualTo(Diagnostic.Kind.CLASSPATH_UNREADABLE);
        assertThat(d.path()).isEqualTo(locked);
      });
    } finally {
      Files.setPosixFilePermissions(locked, PosixFilePermissions.fromString("rwx------"));
    }
  }
}
