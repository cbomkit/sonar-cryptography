package org.pqca.errors;

import java.nio.file.Path;
import java.util.Objects;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;
import org.pqca.scanning.Language;

public record
    Diagnostic(@Nonnull Severity severity, @Nonnull Kind kind, @Nullable Language language,
        @Nullable Path path, @Nonnull String message, @Nullable Throwable cause) {
  public enum Kind {
    ROOT_UNREADABLE,
    WALK_ERROR,
    SYMLINK_SKIPPED,
    CLASSPATH_ROOT_MISSING,
    CLASSPATH_UNREADABLE,
    NO_BUILD_ARTIFACTS,
    FILE_UNREADABLE,
    PARSE_FAILED,
    CHECK_FAILED,
    MODULE_SCAN_FAILED,
    SCANNER_SETUP_FAILED
  }

  public Diagnostic {
    Objects.requireNonNull(severity, "severity");
    Objects.requireNonNull(kind, "kind");
    Objects.requireNonNull(message, "message");
  }

  @Nonnull
  public static Diagnostic of(@Nonnull Severity severity, @Nonnull Kind kind,
      @Nullable Language language, @Nullable Path path, @Nonnull String message) {
    return new Diagnostic(severity, kind, language, path, message, null);
  }

  @Nonnull
  public Diagnostic withCause(@Nullable Throwable throwable) {
    return new Diagnostic(severity, kind, language, path, message, throwable);
  }

  @Nonnull
  public String describe() {
    final StringBuilder sb = new StringBuilder().append(severity).append(' ').append(kind);
    if (language != null) {
      sb.append(" [").append(language).append("]");
    }
    if (path != null) {
      sb.append(' ').append(path);
    }
    sb.append(": ").append(message);
    if (cause != null && cause.getMessage() != null && !message.contains(cause.getMessage())) {
      sb.append(" (").append(cause.getMessage()).append(")");
    }
    return sb.toString();
  }
}
