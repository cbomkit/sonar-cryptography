package org.pqca.indexing;

import java.nio.file.Path;
import java.util.List;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;
import org.pqca.scanning.Language;

public record SourceModule(@Nonnull Language language, @Nonnull String identifier,
    @Nonnull Path root, @Nullable String buildFile, @Nonnull List<SourceFile> files) {
  public SourceModule {
    files = List.copyOf(files);
  }
}
