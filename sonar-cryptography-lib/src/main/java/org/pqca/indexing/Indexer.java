package org.pqca.indexing;

import java.io.IOException;
import java.nio.file.AccessDeniedException;
import java.nio.file.FileVisitResult;
import java.nio.file.FileVisitor;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.Deque;
import java.util.EnumMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import javax.annotation.Nonnull;
import org.pqca.errors.Diagnostic;
import org.pqca.errors.Severity;
import org.pqca.scanning.Language;

public final class Indexer {
  private Indexer() {}

  @Nonnull
  public static ProjectIndex index(
      @Nonnull Path root, @Nonnull Set<Language> languages, @Nonnull SourceFilter filter) {
    return index(root, Path.of(""), languages, filter);
  }

  private static int depth(@Nonnull Path relative) {
    return relative.toString().isEmpty() ? 0 : relative.getNameCount();
  }

  private static boolean isWithin(@Nonnull Path file, @Nonnull Path directory) {
    return directory.toString().isEmpty() || file.startsWith(directory);
  }

  @Nonnull
  private static List<SourceModule> assignModules(@Nonnull Language language, @Nonnull Path scope,
      @Nonnull List<SourceFile> files, @Nonnull Map<Path, String> modulesRoots) {
    final List<Path> deepest = modulesRoots.keySet()
                                   .stream()
                                   .sorted(Comparator.comparingInt(Indexer::depth).reversed())
                                   .toList();
    final Map<Path, List<SourceFile>> byModule = new TreeMap<>();
    for (SourceFile file : files) {
      final Path moduleRoot = deepest.stream()
                                  .filter(candidate -> isWithin(file.path(), candidate))
                                  .findFirst()
                                  .orElse(scope);
      byModule.computeIfAbsent(moduleRoot, unused -> new ArrayList<>()).add(file);
    }
    final List<SourceModule> modules = new ArrayList<>();
    byModule.forEach((moduleRoot, moduleFiles) -> {
      if (moduleFiles.stream().anyMatch(f -> !f.sonarLanguage().equals("gomod"))) {
        modules.add(new SourceModule(language, SourceFilter.normalizedPathString(moduleRoot),
            moduleRoot, modulesRoots.get(moduleRoot), moduleFiles));
      }
    });
    return modules;
  }

  @Nonnull
  public static ProjectIndex index(@Nonnull Path root, @Nonnull Path scope,
      @Nonnull Set<Language> languages, @Nonnull SourceFilter filter) {
    final Path absoluteRoot = root.toAbsolutePath().normalize();
    final Path relativeScope = scope.normalize();
    if (relativeScope.isAbsolute() || relativeScope.startsWith("..")) {
      throw new IllegalArgumentException(
          "Scope must not escape root (" + relativeScope + " is a parent of " + scope + ")");
    }
    final Path walkRoot = resolveLink(absoluteRoot);
    final Walk walk = new Walk(walkRoot, languages, filter);
    try {
      Files.walkFileTree(walkRoot.resolve(relativeScope), Set.of(), Integer.MAX_VALUE, walk);
    } catch (IOException e) {
      walk.diagnostics.add(rootUnreadable(relativeScope, e));
    }
    if (walk.skippedLinks > 0) {
      walk.diagnostics.add(Diagnostic.of(Severity.INFO, Diagnostic.Kind.SYMLINK_SKIPPED, null, null,
          walk.skippedLinks + " symbolic link(s) skipped"));
    }
    final List<SourceModule> modules = new ArrayList<>();
    for (Language language : languages) {
      modules.addAll(
          assignModules(language, relativeScope, walk.files.getOrDefault(language, List.of()),
              walk.moduleRoots.getOrDefault(language, Map.of())));
    }
    return new ProjectIndex(absoluteRoot, modules, walk.diagnostics);
  }

  @Nonnull
  private static Path resolveLink(@Nonnull Path root) {
    try {
      return Files.isSymbolicLink(root) ? root.toRealPath() : root;
    } catch (IOException e) {
      return root;
    }
  }

  @Nonnull
  private static String describe(@Nonnull IOException e) {
    if (e instanceof NoSuchFileException) {
      return "no such file for directory";
    } else if (e instanceof AccessDeniedException) {
      return "permission denied";
    } else {
      return String.valueOf(e.getMessage());
    }
  }

  @Nonnull
  private static Diagnostic rootUnreadable(@Nonnull Path scope, @Nonnull IOException e) {
    return Diagnostic
        .of(Severity.ERROR, Diagnostic.Kind.ROOT_UNREADABLE, null, scope,
            "Cannot read directory: " + describe(e))
        .withCause(e);
  }

  private static final class Walk implements FileVisitor<Path> {
    private final Path root;
    private final Set<Language> languages;
    private final SourceFilter filter;
    private final Map<Language, List<SourceFile>> files = new EnumMap<>(Language.class);
    private final Map<Language, Map<Path, String>> moduleRoots = new EnumMap<>(Language.class);
    private final List<Diagnostic> diagnostics = new ArrayList<>();
    private final Deque<Directory> directories = new ArrayDeque<>();
    private int skippedLinks;

    @Override
    public FileVisitResult preVisitDirectory(Path dir, BasicFileAttributes attrs)
        throws IOException {
      final Path relative = root.relativize(dir);
      final Directory parent = directories.peek();
      if (parent != null) {
        parent.subdirectories().add(dir.getFileName().toString());
        if (filter.skipsDirectory(relative)) {
          return FileVisitResult.SKIP_SUBTREE;
        }
      }
      directories.push(new Directory(relative, new HashSet<>(), new HashSet<>()));
      return FileVisitResult.CONTINUE;
    }

    @Override
    public FileVisitResult visitFile(Path file, BasicFileAttributes attrs) throws IOException {
      if (attrs.isSymbolicLink()) {
        skippedLinks++;
        return FileVisitResult.CONTINUE;
      }
      if (!attrs.isRegularFile()) {
        return FileVisitResult.CONTINUE;
      }
      final String name = file.getFileName().toString();
      final Directory parent = directories.peek();
      if (parent != null) {
        parent.files().add(name);
      }
      final Path relative = root.relativize(file);
      for (Language language : languages) {
        final Optional<String> sonarLanguage = LanguageRules.sonarLanguage(language, name);
        if (sonarLanguage.isEmpty() || filter.skipsFile(relative)) {
          continue;
        }
        final boolean buildFile = sonarLanguage.get().equals("gomod");
        if (!buildFile && !filter.includesTests() && LanguageRules.isTestCode(language, relative)) {
          continue;
        }
        files.computeIfAbsent(language, unused -> new ArrayList<>())
            .add(new SourceFile(relative, language, sonarLanguage.get()));
      }
      return FileVisitResult.CONTINUE;
    }

    @Override
    public FileVisitResult visitFileFailed(Path file, IOException exc) throws IOException {
      final Path relative = root.relativize(file);
      if (directories.isEmpty()) {
        diagnostics.add(rootUnreadable(relative, exc));
      } else {
        diagnostics.add(Diagnostic
                .of(Severity.WARNING, Diagnostic.Kind.WALK_ERROR, null, relative,
                    "Not scanned: " + describe(exc))
                .withCause(exc));
      }
      return FileVisitResult.CONTINUE;
    }

    @Override
    public FileVisitResult postVisitDirectory(Path dir, IOException exc) throws IOException {
      final Directory directory = directories.pop();
      if (exc != null) {
        diagnostics.add(Diagnostic
                .of(Severity.WARNING, Diagnostic.Kind.WALK_ERROR, null, directory.relative(),
                    "Directory not fully listed: " + describe(exc))
                .withCause(exc));
      }
      for (Language language : languages) {
        LanguageRules.moduleMarker(language, directory.files(), directory.subdirectories())
            .ifPresent(marker
                -> moduleRoots.computeIfAbsent(language, unused -> new LinkedHashMap<>())
                    .put(directory.relative(), marker));
      }
      return FileVisitResult.CONTINUE;
    }

    private record Directory(Path relative, Set<String> files, Set<String> subdirectories) {}

    private Walk(Path root, Set<Language> languages, SourceFilter filter) {
      this.root = root;
      this.languages = languages;
      this.filter = filter;
    }
  }
}
