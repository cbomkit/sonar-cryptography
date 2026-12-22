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

import jakarta.annotation.Nonnull;
import java.nio.file.Path;
import java.util.List;
import java.util.Objects;

/**
 * A module and its selected files, all absolute local paths. Use the checkout for loose files.
 *
 * <p>Each file must lie in {@code directory} and appear once across a scan. The scan checks this,
 * not the constructor, so the record can be built during the caller's walk.
 */
public record SourceModule(@Nonnull Path directory, @Nonnull List<Path> files) {
    public SourceModule {
        Objects.requireNonNull(directory, "directory");
        files = List.copyOf(files);
    }
}
