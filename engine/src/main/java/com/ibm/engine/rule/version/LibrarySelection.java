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

import com.ibm.engine.rule.IDetectionRule;
import com.ibm.engine.rule.RuleSets;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;

/**
 * The library releases a user supplies for an analysis, e.g. {@code bcprov@1.81}. With nothing
 * supplied, every rule set runs. Otherwise a library's rule set runs only if its library is
 * supplied and its range holds the release, and a platform's ({@link LibraryVersions#platform()})
 * unless its platform is supplied with a release outside its range. A rule set that names no
 * library does not run.
 */
public final class LibrarySelection {

    public static final LibrarySelection ALL = new LibrarySelection(Map.of());

    @Nonnull private final Map<String, Version> releaseByLibrary;

    private LibrarySelection(@Nonnull Map<String, Version> releaseByLibrary) {
        this.releaseByLibrary = releaseByLibrary;
    }

    /** Only libraries of rule sets built so far are accepted, so build the rules first. */
    @Nonnull
    public static LibrarySelection parse(@Nullable String text) {
        return parse(text, RuleSets.declaredLibraries());
    }

    /** Unknown ids are rejected, so a typo cannot leave a library's rules running unnoticed. */
    @Nonnull
    public static LibrarySelection parse(
            @Nullable String text, @Nonnull Collection<String> knownLibraries) {
        if (text == null || text.isBlank()) {
            return ALL;
        }
        final Map<String, Version> releases = new LinkedHashMap<>();
        for (String entry : Arrays.stream(text.split(",")).map(String::trim).toList()) {
            if (entry.isEmpty()) {
                continue;
            }
            final int at = entry.indexOf('@');
            if (at <= 0 || at == entry.length() - 1 || entry.indexOf('@', at + 1) >= 0) {
                throw new IllegalArgumentException(
                        "'"
                                + entry
                                + "' is not a library release; write it as library@version,"
                                + " e.g. bcprov@1.81");
            }
            final String library = entry.substring(0, at).trim();
            if (!knownLibraries.contains(library)) {
                throw new IllegalArgumentException(
                        "Unknown library '"
                                + library
                                + "' in '"
                                + entry
                                + "'; known libraries are "
                                + knownLibraries.stream().sorted().toList());
            }
            final Version version;
            try {
                version = Version.of(entry.substring(at + 1).trim());
            } catch (IllegalArgumentException e) {
                throw new IllegalArgumentException("In '" + entry + "': " + e.getMessage(), e);
            }
            if (releases.put(library, version) != null) {
                throw new IllegalArgumentException(
                        "Library '" + library + "' is given more than one release");
            }
        }
        return releases.isEmpty()
                ? ALL
                : new LibrarySelection(Collections.unmodifiableMap(releases));
    }

    public boolean selects(@Nonnull RuleSetVersions versions) {
        if (isAll()) {
            return true;
        }
        final Optional<Version> release = versions.libraryId().flatMap(this::releaseOf);
        if (release.isPresent()) {
            return versions.range().contains(release.get());
        }
        return versions.platform();
    }

    public boolean selects(@Nonnull IDetectionRule<?> rule) {
        return isAll() || selects(RuleSets.versionsOfRule(rule));
    }

    @Nonnull
    public <T> List<IDetectionRule<T>> select(@Nonnull List<IDetectionRule<T>> rules) {
        if (isAll()) {
            return rules;
        }
        return rules.stream().filter(this::selects).toList();
    }

    public boolean isAll() {
        return releaseByLibrary.isEmpty();
    }

    @Nonnull
    public Optional<Version> releaseOf(@Nonnull String library) {
        return Optional.ofNullable(releaseByLibrary.get(library));
    }

    @Nonnull
    @Override
    public String toString() {
        if (isAll()) {
            return "all";
        }
        return String.join(
                ",",
                releaseByLibrary.entrySet().stream()
                        .map(entry -> entry.getKey() + "@" + entry.getValue())
                        .toList());
    }
}
