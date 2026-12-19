package org.pqca.indexing;

import org.pqca.scanning.Language;

import javax.annotation.Nonnull;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;

public final class LanguageRules {
  private static final Set<String> TEST_DIRS = Set.of("test", "tests");
  private LanguageRules() {}

  @Nonnull
  public static Optional<String> sonarLanguage(@Nonnull Language language, @Nonnull String name) {
    if (language == Language.GO && name.equals("go.mod")) {
      return Optional.of("gomod");
    }
    final int dotLoc = name.lastIndexOf('.');
    if (dotLoc < 1) {
      return Optional.empty();
    }
    final String extension = name.substring(dotLoc + 1);
    if (!language.fileExtensions().contains(
            language == Language.CPP ? extension.toLowerCase(Locale.ROOT) : extension)) {
      return Optional.empty();
    }
    if (language == Language.JAVA
        && (name.equals("package-info.java") || name.equals("module-info.java"))) {
      return Optional.empty();
    }
    return Optional.of(language.sonarKey());
  }

  @Nonnull
  private static List<String> directories(@Nonnull Path relativePath) {
    final List<String> dirs = new ArrayList<>();
    final Path parent = relativePath.getParent();
    if (parent != null) {
      for (Path segment : parent) {
        dirs.add(segment.toString());
      }
    }
    return dirs;
  }

  private static boolean containsSequence(
      @Nonnull List<String> segments, @Nonnull String first, @Nonnull String second) {
    return Collections.indexOfSubList(segments, List.of(first, second)) != -1;
  }

  public static boolean isTestCode(@Nonnull Language language, @Nonnull Path relativePath) {
    final String name = relativePath.getFileName().toString();
    final List<String> dirs = directories(relativePath);
    return switch (language) {
      case PYTHON ->
        name.startsWith("test_") || name.endsWith("_test.py") || name.equals("conftest.py")
            || dirs.stream().anyMatch(TEST_DIRS::contains);
      case GO -> name.endsWith("_test.go") || dirs.contains("testdata");
      case JAVA ->
        name.endsWith("Test.java") || name.endsWith("Tests.java") || name.endsWith("IT.java")
            || containsSequence(dirs, "src", "test");
      case CSHARP ->
        name.endsWith("Tests.cs")
            || dirs.stream().anyMatch(
                d -> d.endsWith(".Tests") || d.endsWith(".Test") || TEST_DIRS.contains(d));
      case CPP -> dirs.stream().anyMatch(TEST_DIRS::contains);
    };
  }
  @Nonnull
  private static Optional<String> firstPresent(
      @Nonnull Set<String> fileNames, @Nonnull String... candidates) {
    return Arrays.stream(candidates).filter(fileNames::contains).findFirst();
  }

  @Nonnull
  public static Optional<String> moduleMarker(@Nonnull Language language,
      @Nonnull Set<String> fileNames, @Nonnull Set<String> directoryNames) {
    return switch (language) {
      case JAVA ->
        directoryNames.contains("src")
            ? firstPresent(fileNames, "pom.xml", "build.gradle", "build.gradle.kts")
            : Optional.empty();
      case PYTHON -> firstPresent(fileNames, "pyproject.toml", "setup.py", "setup.cfg");
      case GO -> firstPresent(fileNames, "go.mod");
      case CSHARP -> fileNames.stream().filter(n -> n.endsWith(".csproj")).sorted().findFirst();
      case CPP -> firstPresent(fileNames, "CMakeLists.txt", "GNUmakefile", "makefile", "Makefile");
    };
  }
}
