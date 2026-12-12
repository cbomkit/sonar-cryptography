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
package com.ibm.engine.rule.version;

import java.util.Objects;
import java.util.Optional;
import javax.annotation.Nonnull;

/** The library and range a rule set declares with {@link LibraryVersions}. */
public record LibraryRange(@Nonnull String library, @Nonnull VersionRange range) {

    public LibraryRange {
        Objects.requireNonNull(library, "library");
        Objects.requireNonNull(range, "range");
        if (library.isBlank()) {
            throw new IllegalArgumentException("A library range needs a library id");
        }
    }

    @Nonnull
    public static Optional<LibraryRange> of(@Nonnull RuleSetVersions versions) {
        return versions.libraryId().map(library -> new LibraryRange(library, versions.range()));
    }

    /** E.g. {@code bcprov@[1.84,)}; an empty bound is open. */
    @Nonnull
    public String notation() {
        return library
                + "@["
                + range.sinceVersion().map(Version::toString).orElse("")
                + ","
                + range.untilVersion().map(Version::toString).orElse("")
                + ")";
    }
}
