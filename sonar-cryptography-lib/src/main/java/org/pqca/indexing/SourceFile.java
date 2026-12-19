package org.pqca.indexing;

import java.nio.file.Path;
import javax.annotation.Nonnull;
import org.pqca.scanning.Language;

public record
    SourceFile(@Nonnull Path path, @Nonnull Language language, @Nonnull String sonarLanguage) {}
