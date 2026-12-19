package org.pqca.scanning;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;
import org.apache.commons.lang3.ObjectUtils;

public final class BuildToolCaches {
  private static final Pattern REPO_LOCAL =
      Pattern.compile("-Dmaven\\.repo\\.local=(\"[^\"]*\"|'[^']*'|\\S+)");
  private BuildToolCaches() {}

  @Nullable
  private static Path home(@Nullable String home) {
    // '/homeless-shelter' is Nix's sandbox home; if we don't want to hardcode these it would be a
    // simply patch for those using Nix
    return home == null || home.isBlank() || home.equals("/homeless-shelter") ? null
                                                                              : Path.of(home);
  }

  @Nullable
  private static String repoLocal(@Nullable String args) {
    if (args == null) {
      return null;
    }
    final Matcher matcher = REPO_LOCAL.matcher(args);
    if (!matcher.find()) {
      return null;
    }
    final String value = matcher.group(1);
    return value.length() >= 2 && (value.startsWith("\"") || value.startsWith("'"))
            && value.endsWith(value.substring(0, 1))
        ? value.substring(1, value.length() - 1)
        : value;
  }
  @Nonnull
  public static List<Path> jarLocations(@Nonnull Map<String, String> environment) {
    final List<Path> locations = new ArrayList<>();
    final Path home = home(environment.get("HOME"));
    final String repoLocal = ObjectUtils.firstNonNull(
        repoLocal(environment.get("MAVEN_ARGS")), repoLocal(environment.get("MAVEN_OPTS")));
    if (repoLocal != null) {
      locations.add(Path.of(repoLocal));
    } else if (home != null) {
      locations.add(home.resolve(".m2").resolve("repository"));
    }
    final String gradleHome = environment.get("GRADLE_USER_HOME");
    final Path gradle = gradleHome != null && !gradleHome.isBlank()
        ? Path.of(gradleHome)
        : Optional.ofNullable(home).map(path -> path.resolve(".gradle")).orElse(null);
    if (gradle != null) {
      locations.add(gradle.resolve("caches").resolve("modules-2").resolve("files-2.1"));
    }
    return locations;
  }
}
