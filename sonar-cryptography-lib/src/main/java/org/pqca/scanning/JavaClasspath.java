package org.pqca.scanning;

import java.io.IOException;
import java.nio.file.AccessDeniedException;
import java.nio.file.FileSystems;
import java.nio.file.FileVisitResult;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.PathMatcher;
import java.nio.file.SimpleFileVisitor;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import javax.annotation.Nonnull;
import org.pqca.errors.Diagnostic;
import org.pqca.errors.Severity;

public record JavaClasspath(@Nonnull List<Path> jars, @Nonnull List<Path> classDirectories) {
  public static final JavaClasspath EMPTY = new JavaClasspath(List.of(), List.of());

  public JavaClasspath {
    jars = List.copyOf(jars);
    classDirectories = List.copyOf(classDirectories);
  }

  public boolean isEmpty() {
    return jars.isEmpty() && classDirectories.isEmpty();
  }

  @Nonnull
  public static Builder builder() {
    return new Builder();
  }

  public record
      Resolution(@Nonnull JavaClasspath classpath, @Nonnull List<Diagnostic> diagnostics) {
    public Resolution {
      diagnostics = List.copyOf(diagnostics);
    }
  }

  public static final class Builder {
    private record Source(Path root, PathMatcher jarMatcher, boolean optional, boolean classes) {}

    private static final PathMatcher SUPPORTED_ARCHIVE_FORMATS =
        FileSystems.getDefault().getPathMatcher("glob:**.{jar,zip}");

    private final List<Source> sources = new ArrayList<>();
    private Builder() {}

    @Nonnull
    public Builder jars(@Nonnull Path root) {
      sources.add(new Source(root, SUPPORTED_ARCHIVE_FORMATS, false, false));
      return this;
    }

    @Nonnull
    public Builder optionalJars(@Nonnull Path root) {
      sources.add(new Source(root, SUPPORTED_ARCHIVE_FORMATS, true, false));
      return this;
    }

    @Nonnull
    public Builder jars(@Nonnull Path root, @Nonnull String glob) {
      sources.add(
          new Source(root, FileSystems.getDefault().getPathMatcher("glob:" + glob), false, false));
      return this;
    }

    @Nonnull
    public Builder classDirectoriesBelow(@Nonnull Path root) {
      sources.add(new Source(root, SUPPORTED_ARCHIVE_FORMATS, true, true));
      return this;
    }

    private static Diagnostic missingRoot(Source source, Path root, IOException e) {
      final boolean missing = e instanceof NoSuchFileException;
      if (missing) {
        return Diagnostic.of(source.optional() && missing ? Severity.INFO : Severity.WARNING,
            Diagnostic.Kind.CLASSPATH_ROOT_MISSING, Language.JAVA, root,
            "Java dependency does not exist");
      }
      return Diagnostic.of(Severity.WARNING, Diagnostic.Kind.CLASSPATH_ROOT_MISSING, Language.JAVA,
          root,
          "Java dependency %s".formatted(e instanceof AccessDeniedException
                  ? "is not readable"
                  : String.valueOf(e.getMessage())));
    }

    private static boolean isClassDirectory(Path dir) {
      final Path name = dir.getFileName();
      final Path parent = dir.getParent();
      if (name == null || parent == null || parent.getFileName() == null) {
        return false;
      }
      if (name.toString().equals("classes") && parent.getFileName().toString().equals("target")) {
        return true;
      }
      final Path classes = parent.getParent();
      final Path build = Optional.ofNullable(classes).map(Path::getParent).orElse(null);
      return name.toString().equals("main") && classes != null && build != null
          && classes.getFileName().toString().equals("classes")
          && Optional.ofNullable(build.getFileName())
                 .filter(n -> n.toString().equals("build"))
                 .isPresent();
    }

    private static boolean matches(Source source, Path root, Path file) {
      final Path relative = root.equals(file) ? file.getFileName() : root.relativize(file);
      return source.jarMatcher() == SUPPORTED_ARCHIVE_FORMATS
          ? SUPPORTED_ARCHIVE_FORMATS.matches(file)
          : source.jarMatcher().matches(relative);
    }

    @Nonnull
    public Resolution resolve() {
      final Set<Path> jars = new LinkedHashSet<>();
      final Set<Path> classDirs = new LinkedHashSet<>();
      final List<Diagnostic> diagnostics = new ArrayList<>();
      for (Source source : sources) {
        final Path root = source.root().toAbsolutePath().normalize();
        final List<Path> found = new ArrayList<>();
        try {
          Files.walkFileTree(root, Set.of(), Integer.MAX_VALUE, new SimpleFileVisitor<>() {
            @Override
            public FileVisitResult preVisitDirectory(Path dir, BasicFileAttributes attrs) {
              if (source.classes() && isClassDirectory(dir)) {
                found.add(dir);
                return FileVisitResult.SKIP_SUBTREE;
              }
              final String name = dir.getFileName().toString();
              return !dir.equals(root) && name.startsWith(".") ? FileVisitResult.SKIP_SUBTREE
                                                               : FileVisitResult.CONTINUE;
            }

            @Override
            public FileVisitResult visitFile(Path file, BasicFileAttributes attrs) {
              if (!source.classes() && attrs.isRegularFile() && matches(source, root, file)) {
                found.add(file);
              }
              return FileVisitResult.CONTINUE;
            }

            @Override
            public FileVisitResult visitFileFailed(Path file, IOException e) {
              if (file.equals(root)) {
                diagnostics.add(missingRoot(source, root, e));
              } else {
                diagnostics.add(Diagnostic
                        .of(Severity.WARNING, Diagnostic.Kind.CLASSPATH_UNREADABLE, Language.JAVA,
                            file, "Java dependency was not readable")
                        .withCause(e));
              }
              return FileVisitResult.CONTINUE;
            }
          });
        } catch (IOException e) {
          diagnostics.add(missingRoot(source, root, e));
        }
        found.sort(null);
        (source.classes() ? classDirs : jars).addAll(found);
      }
      return new Resolution(
          new JavaClasspath(List.copyOf(jars), List.copyOf(classDirs)), diagnostics);
    }
  }
}
