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
import java.io.File;
import java.io.IOException;
import java.nio.file.Path;
import java.util.List;
import java.util.function.Consumer;
import java.util.function.Function;
import org.pqca.errors.ClientDisconnected;

/** Recognizes paths without starting a scanner and creates one scanner per scan. */
record PathLanguageAdapter(
        @Nonnull LanguageFiles files, @Nonnull Function<File, ScannerService> scannerFactory)
        implements LanguageAdapter {
    @Override
    public boolean accepts(@Nonnull Path file) {
        return files.accepts(file);
    }

    @Override
    public boolean isModule(@Nonnull Path directory) {
        return files.isModule(directory);
    }

    @Override
    @Nonnull
    public ScanResultDTO scan(
            @Nonnull Path checkoutRoot,
            @Nonnull List<SourceModule> modules,
            @Nonnull Consumer<List<INode>> collector,
            @Nullable String libraries)
            throws IOException {
        // A relative root would silently resolve against the working directory.
        if (!checkoutRoot.isAbsolute()) {
            throw new IllegalArgumentException("Expected an absolute path: " + checkoutRoot);
        }
        ScannerService scanner = scannerFactory.apply(checkoutRoot.toFile());
        scanner.setLibraries(libraries);

        // Without a progress dispatcher, nothing in the scan can disconnect.
        try {
            return scanner.scan(modules, collector);
        } catch (ClientDisconnected impossible) {
            throw new IllegalStateException(impossible);
        }
    }
}
