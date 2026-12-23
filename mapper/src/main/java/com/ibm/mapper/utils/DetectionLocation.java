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

import com.ibm.engine.rule.version.LibraryRange;
import java.io.File;
import java.nio.file.Path;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;

/**
 * A detection's location, optional source coordinates, and any evidence from a source rule.
 *
 * <p>{@code library} is the library or platform of the detecting rule set, as it declares in
 * {@code @LibraryVersions}; enrichers dispatch on it. {@code libraryRange} is that set's range, if
 * it is a library's. The range takes no part in {@link #equals}, so nodes found at the same place
 * still merge.
 *
 * @param keywords ordered evidence for this location. The first keyword, if present, becomes the
 *     CycloneDX occurrence's {@code additionalContext}. A TLS named group takes precedence.
 */
public record DetectionLocation(
        @Nonnull String filePath,
        @Nullable Integer lineNumber,
        @Nullable Integer offSet,
        @Nonnull List<String> keywords,
        @Nullable String library,
        @Nullable LibraryRange libraryRange) {

    /** Preserves the location supplied by the scanner. */
    public DetectionLocation {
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

    public DetectionLocation(
            @Nonnull String filePath,
            @Nullable Integer lineNumber,
            @Nullable Integer offSet,
            @Nonnull List<String> keywords,
            @Nullable String library) {
        this(filePath, lineNumber, offSet, keywords, library, null);
    }

    /** Records a non-file location such as {@code host:port} without interpreting it as a path. */
    @Nonnull
    public static DetectionLocation nonFile(@Nonnull String location) {
        return new DetectionLocation(location, null, null, List.of(), null);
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

    @Nonnull
    public Optional<String> libraryIfAny() {
        return Optional.ofNullable(library);
    }

    @Nonnull
    public Optional<LibraryRange> libraryRangeIfAny() {
        return Optional.ofNullable(libraryRange);
    }

    @Nonnull
    public DetectionLocation withLibraryRange(@Nonnull LibraryRange range) {
        return new DetectionLocation(filePath, lineNumber, offSet, keywords, library, range);
    }

    /** Returns the same location with an immutable copy of the supplied keywords. */
    @Nonnull
    public DetectionLocation withKeywords(@Nonnull List<String> keywords) {
        return new DetectionLocation(
                filePath, lineNumber, offSet, List.copyOf(keywords), library, libraryRange);
    }

    /** Replaces all keywords with the occurrence's CycloneDX {@code additionalContext}. */
    @Nonnull
    public DetectionLocation withAdditionalContext(@Nonnull String context) {
        return withKeywords(List.of(context));
    }

    private static String scanRelativePath(@Nonnull String relativePath) {
        // Keep file evidence inside the logical scan root without accessing the filesystem.
        Path path = Path.of(relativePath).normalize();
        if (path.getRoot() != null || path.startsWith("..") || path.toString().isEmpty()) {
            throw new IllegalArgumentException("Expected a file path relative to the scan root");
        }

        // Use forward slashes for recorded paths on every platform.
        return path.toString().replace(File.separatorChar, '/');
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof DetectionLocation location
                && filePath.equals(location.filePath)
                && Objects.equals(lineNumber, location.lineNumber)
                && Objects.equals(offSet, location.offSet)
                && keywords.equals(location.keywords)
                && Objects.equals(library, location.library);
    }

    @Override
    public int hashCode() {
        return Objects.hash(filePath, lineNumber, offSet, keywords, library);
    }
}
