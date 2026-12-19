package org.pqca.indexing;

import java.nio.file.Path;
import java.util.List;
import javax.annotation.Nonnull;
import org.pqca.errors.Diagnostic;
import org.pqca.scanning.Language;

public record ProjectIndex(@Nonnull Path root, @Nonnull List<SourceModule> modules,
    @Nonnull List<Diagnostic> diagnostics) {
  public ProjectIndex {
    modules = List.copyOf(modules);
    diagnostics = List.copyOf(diagnostics);
  }

  @Nonnull
  public List<SourceModule> modules(@Nonnull Language language) {
    return modules.stream().filter(m -> m.language() == language).toList();
  }

  public int fileCount() {
    return modules.stream().mapToInt(m -> m.files().size()).sum();
  }
}
