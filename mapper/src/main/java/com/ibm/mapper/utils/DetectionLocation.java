/*
 * Sonar Cryptography Plugin
 * Copyright (C) 2024 PQCA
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
package com.ibm.mapper.utils;

import com.ibm.engine.rule.IBundle;
import java.io.File;
import java.nio.file.Path;
import java.util.List;
import java.util.Objects;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;

/** A detection's file path, optional source coordinates, and any evidence from a source rule. */
public record DetectionLocation(
        @Nonnull String filePath,
        @Nullable Integer lineNumber,
        @Nullable Integer offSet,
        @Nonnull List<String> keywords,
        @Nullable IBundle bundle) {

    /** Preserves the file path supplied by a source scanner. */
    public DetectionLocation {
        // Both source and file evidence require a path and use an empty list for missing keywords.
        Objects.requireNonNull(filePath, "filePath");
        Objects.requireNonNull(keywords, "keywords");

        // Columns start at zero and only identify a position when a line is known.
        if (lineNumber != null && lineNumber < 1) {
            throw new IllegalArgumentException("Line numbers start at 1");
        }
        if (offSet != null && (lineNumber == null || offSet < 0)) {
            throw new IllegalArgumentException(
                    "An offset requires a line and must be non-negative");
        }
    }

    /** Records a file using its path relative to the scan root. */
    public DetectionLocation(@Nonnull String relativePath) {
        this(scanRelativePath(relativePath), null, null, List.of(), null);
    }

    /** Records the one-based line where the evidence begins. */
    public DetectionLocation(@Nonnull String relativePath, int lineNumber) {
        this(scanRelativePath(relativePath), lineNumber, null, List.of(), null);
    }

    /** Records the one-based line and zero-based column where the evidence begins. */
    public DetectionLocation(@Nonnull String relativePath, int lineNumber, int offSet) {
        this(scanRelativePath(relativePath), lineNumber, offSet, List.of(), null);
    }

    private static String scanRelativePath(@Nonnull String relativePath) {
        // Keep file evidence inside the logical scan root without accessing the filesystem.
        Path path = Path.of(relativePath).normalize();
        if (path.getRoot() != null || path.startsWith("..") || path.toString().isBlank()) {
            throw new IllegalArgumentException("Expected a file path relative to the scan root");
        }

        // Use forward slashes for recorded paths on every platform.
        return path.toString().replace(File.separatorChar, '/');
    }
}
