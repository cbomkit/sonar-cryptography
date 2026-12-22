/*
 * Sonar Cryptography Plugin
 * Copyright (C) 2026 PQCA
 *
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to you under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.pqca.scanning;

import com.ibm.mapper.model.INode;
import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.io.IOException;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;

/**
 * A standalone scanner for callers that already walk the checkout. Adapters are stateless and safe
 * to share between threads. Each scan creates its own analyzer, and scans of the same language run
 * one at a time.
 */
public interface LanguageAdapter {
    /** The languages selected when this library was built, without starting their analyzers. */
    @Nonnull
    static Map<Language, LanguageAdapter> bundled() {
        return GeneratedLanguageAdapters.BUNDLED;
    }

    /**
     * Checks the filename alone, without touching the disk. Accepted names include tests and
     * supporting files such as Go's {@code go.mod} and Java's JARs and ZIPs. The caller selects
     * regular files and applies its own exclusions.
     */
    boolean accepts(@Nonnull Path file);

    /**
     * Checks this directory for the language's build markers, which reads the file system. Callers
     * that look up the nearest module of many files should cache the answer per directory.
     */
    boolean isModule(@Nonnull Path directory);

    /**
     * Scans just the supplied files with every rule. Same as {@link #scan(Path, List, Consumer,
     * String)} with no library selection.
     */
    @Nonnull
    default ScanResultDTO scan(
            @Nonnull Path checkoutRoot,
            @Nonnull List<SourceModule> modules,
            @Nonnull Consumer<List<INode>> collector)
            throws IOException {
        return scan(checkoutRoot, modules, collector, null);
    }

    /**
     * Scans just the supplied files, preserving checkout-relative evidence. Use the same collector
     * for successive languages to build a single report.
     *
     * <p>Every path must be absolute. Each module directory must lie in the checkout and appear
     * once, and each file must lie in its module and appear once across the scan. Paths are
     * normalized without resolving links: the caller decides which links to follow. Java resolves
     * types from the JDK, the sources selected for the same module and the archives selected
     * anywhere in the scan. It skips, with a warning, an archive it cannot use safely.
     *
     * <p>A runtime exception from the collector stops further deliveries. The analyzer stops before
     * its next module, cleans up and the scan rethrows the exception.
     *
     * @param libraries the library releases the project uses, e.g. {@code bcprov@1.81}, or {@code
     *     null} to run every rule. Rules for other releases are skipped.
     * @return source counts and timing, with no CBOM
     * @throws IllegalArgumentException for a relative path, a module outside the checkout or listed
     *     twice, a file outside its module or listed twice, an unsupported name, or an unknown
     *     library
     * @throws IOException if a selected source is not a regular file or cannot be read, before any
     *     finding is delivered
     */
    @Nonnull
    ScanResultDTO scan(
            @Nonnull Path checkoutRoot,
            @Nonnull List<SourceModule> modules,
            @Nonnull Consumer<List<INode>> collector,
            @Nullable String libraries)
            throws IOException;
}
