package org.pqca.indexing;

import java.nio.file.FileSystems;
import java.nio.file.Path;
import java.nio.file.PathMatcher;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.function.Predicate;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import javax.annotation.Nonnull;
import org.jspecify.annotations.NonNull;

public final class SourceFilter {
  public static final Set<String> DEFAULT_IGNORED_DIRECTORIES =
      Set.of("node_modules", "__pycache__", "venv", "site-packages", "vendor", "CMakeFiles");

  private final boolean includeTests;
  private final Set<String> ignoredDirectories;
  private final List<Predicate<String>> excludes;

  private SourceFilter(Builder builder) {
    this.includeTests = builder.includeTests;
    this.ignoredDirectories = Set.copyOf(builder.ignoredDirectories);
    this.excludes = List.copyOf(builder.excludes);
  }

  @Nonnull
  public static Builder builder() {
    return new Builder();
  }

  @Nonnull
  public static SourceFilter defaults() {
    return builder().build();
  }

  public boolean includesTests() {
    return includeTests;
  }

  private boolean matchesExcludes(@Nonnull String path) {
    return excludes.stream().anyMatch(exclude -> exclude.test(path));
  }

  @Nonnull
  static String normalizedPathString(@Nonnull Path relativePath) {
    return String.join("/", Stream.of(relativePath).map(Path::toString).toList());
  }

  public boolean skipsDirectory(@Nonnull Path relativePath) {
    final String name = relativePath.getFileName().toString();
    return name.startsWith(".") || ignoredDirectories.contains(name)
        || matchesExcludes(normalizedPathString(relativePath) + "/");
  }

  public boolean skipsFile(@Nonnull Path relativePath) {
    return matchesExcludes(normalizedPathString(relativePath));
  }

  public static final class Builder {
    private boolean includeTests;
    private Set<String> ignoredDirectories = DEFAULT_IGNORED_DIRECTORIES;
    private final List<Predicate<String>> excludes = new ArrayList<>();

    private Builder() {}

    @Nonnull
    public Builder includeTests(boolean include) {
      this.includeTests = include;
      return this;
    }

    @Nonnull
    public Builder ignoredDirectories(@Nonnull Set<String> names) {
      this.ignoredDirectories = Set.copyOf(names);
      return this;
    }

    @Nonnull
    public Builder exclude(@Nonnull String pattern) {
      if (pattern.startsWith("glob:")) {
        final PathMatcher matcher = FileSystems.getDefault().getPathMatcher(pattern);
        excludes.add(path -> matcher.matches(Path.of(stripTrailingSlash(path))));
      } else {
        final String regex =
            pattern.startsWith("regex:") ? pattern.substring("regex:".length()) : pattern;
        final Pattern compiled = Pattern.compile(regex);
        excludes.add(path -> compiled.matcher(path).find());
      }
      return this;
    }

    @Nonnull
    private static String stripTrailingSlash(@Nonnull String path) {
      return path.endsWith("/") ? path.substring(0, path.length() - 1) : path;
    }

    @Nonnull
    public Builder exclude(@NonNull List<String> patterns) {
      for (String p : patterns) {
        exclude(p);
      }
      return this;
    }

    @Nonnull
    public SourceFilter build() {
      return new SourceFilter(this);
    }
  }
}
