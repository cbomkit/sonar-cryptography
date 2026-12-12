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

import com.ibm.engine.rule.DetectionRuleSet;
import java.util.Optional;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;

/**
 * The versions a {@link DetectionRuleSet} targets, read from its {@link LibraryVersions}
 * annotation. A rule set without the annotation has no library and an {@linkplain VersionRange#ANY
 * unbounded} range.
 */
public record RuleSetVersions(
        @Nonnull Class<?> ruleSet,
        @Nullable String library,
        @Nonnull VersionRange range,
        @Nonnull String note) {

    public static final RuleSetVersions NONE =
            new RuleSetVersions(Object.class, null, VersionRange.ANY, "");

    @Nonnull
    public static RuleSetVersions of(@Nonnull Class<?> ruleSet) {
        final LibraryVersions annotation = ruleSet.getAnnotation(LibraryVersions.class);
        if (annotation == null) {
            return new RuleSetVersions(ruleSet, null, VersionRange.ANY, "");
        }
        if (annotation.library().isBlank()) {
            throw new IllegalArgumentException(
                    ruleSet.getName() + ": @LibraryVersions needs a library id");
        }
        try {
            return new RuleSetVersions(
                    ruleSet,
                    annotation.library(),
                    VersionRange.of(annotation.since(), annotation.until()),
                    annotation.note());
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException(
                    ruleSet.getName() + ": invalid @LibraryVersions: " + e.getMessage(), e);
        }
    }

    @Nonnull
    public Optional<String> libraryId() {
        return Optional.ofNullable(library);
    }

    /** Whether the rule set applies to every release, which is the case without the annotation. */
    public boolean isUnrestricted() {
        return range.isUnbounded();
    }

    /**
     * Whether the rule set applies to the given release of its library. A rule set without a
     * library applies to every release of every library.
     */
    public boolean appliesTo(@Nonnull String libraryId, @Nonnull Version version) {
        return library == null || !library.equals(libraryId) || range.contains(version);
    }
}
