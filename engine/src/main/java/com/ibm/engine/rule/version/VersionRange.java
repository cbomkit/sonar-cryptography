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

import java.util.Optional;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;

/**
 * A half-open range of versions, {@code [since, until)}: {@code since} is the first release that
 * has the API, {@code until} the first release that no longer has it there. Either bound may be
 * absent, meaning the range is open on that side; {@link #ANY} is open on both.
 */
public record VersionRange(@Nullable Version since, @Nullable Version until) {

    public static final VersionRange ANY = new VersionRange(null, null);

    public VersionRange {
        if (since != null && until != null && since.compareTo(until) >= 0) {
            throw new IllegalArgumentException(
                    "Empty version range: since " + since + " is not before until " + until);
        }
    }

    /** Builds a range from annotation values, where an empty string means "unbounded". */
    @Nonnull
    public static VersionRange of(@Nonnull String since, @Nonnull String until) {
        return new VersionRange(
                since.isEmpty() ? null : Version.of(since),
                until.isEmpty() ? null : Version.of(until));
    }

    public boolean contains(@Nonnull Version version) {
        return (since == null || version.compareTo(since) >= 0)
                && (until == null || version.compareTo(until) < 0);
    }

    public boolean isUnbounded() {
        return since == null && until == null;
    }

    @Nonnull
    public Optional<Version> sinceVersion() {
        return Optional.ofNullable(since);
    }

    @Nonnull
    public Optional<Version> untilVersion() {
        return Optional.ofNullable(until);
    }

    /** Maven range notation, e.g. {@code [1.79,1.86)}, {@code [1.84,)} or {@code (,1.87)}. */
    @Nonnull
    @Override
    public String toString() {
        if (isUnbounded()) {
            return "*";
        }
        return (since == null ? "(" : "[" + since) + "," + (until == null ? "" : until) + ")";
    }
}
