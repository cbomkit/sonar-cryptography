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
import java.io.IOException;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;
import org.pqca.errors.ClientDisconnected;

/** A standalone scanner for callers that already walk the checkout. */
public interface LanguageAdapter {
    /** The languages selected when this library was built, without starting their analyzers. */
    @Nonnull
    static Map<Language, LanguageAdapter> bundled() {
        return GeneratedLanguageAdapters.BUNDLED;
    }

    /**
     * Checks the filename alone, including tests and supporting files such as Go's {@code go.mod}
     * and Java's JARs and ZIPs. The caller selects regular files and applies its own exclusions.
     */
    boolean accepts(@Nonnull Path file);

    /** Checks the build markers in this directory. The caller groups files by nearest module. */
    boolean isModule(@Nonnull Path directory);

    /**
     * Scans just the supplied files, preserving checkout-relative evidence. Use the same collector
     * for successive languages to build a single report. The caller decides which links to follow;
     * paths are normalized without resolving links. A runtime exception from the collector stops
     * further deliveries and is rethrown after analyzer cleanup.
     *
     * @return source counts and timing, with no CBOM
     * @throws IllegalArgumentException for relative paths, modules outside the checkout, files
     *     outside their module, unsupported names or duplicate files
     * @throws IOException if a selected file cannot be read
     */
    @Nonnull
    ScanResultDTO scan(
            @Nonnull Path checkoutRoot,
            @Nonnull List<SourceModule> modules,
            @Nonnull Consumer<List<INode>> collector)
            throws IOException, ClientDisconnected;
}
