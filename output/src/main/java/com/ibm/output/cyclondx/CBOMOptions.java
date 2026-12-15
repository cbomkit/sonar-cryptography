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
package com.ibm.output.cyclondx;

import com.github.packageurl.PackageURL;
import java.nio.file.Path;
import java.util.List;
import java.util.Optional;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;
import org.cyclonedx.Version;

/**
 * Settings for one analysis, shared by all its CBOMs.
 *
 * @param projectDirectory the root evidence locations are made relative to, or {@code null} to keep
 *     the locations the scanners supply
 * @param subject the package URL of the software the CBOM describes, or {@code null} to name none
 * @param behaviorsEnabled whether to annotate the CBOM with the security behaviors of its findings,
 *     an experimental feature
 * @param specVersion the CycloneDX specification used for mapping and serialization
 */
public record CBOMOptions(
        @Nullable Path projectDirectory,
        @Nullable PackageURL subject,
        boolean behaviorsEnabled,
        @Nonnull Version specVersion) {

    /** Oldest first. Only versions with a mapping can become the default. */
    public static final List<Version> SUPPORTED_VERSIONS =
            CBOMMapping.BY_VERSION.keySet().stream().sorted().toList();

    /** Latest supported CycloneDX version, no project root, no subject and no behaviors. */
    public static final CBOMOptions DEFAULT = builder().build();

    public CBOMOptions {
        if (!SUPPORTED_VERSIONS.contains(specVersion)) {
            throw new IllegalArgumentException("Unsupported CycloneDX version: " + specVersion);
        }
    }

    public CBOMOptions(
            @Nullable Path projectDirectory,
            @Nullable PackageURL subject,
            boolean behaviorsEnabled) {
        this(projectDirectory, subject, behaviorsEnabled, DEFAULT.specVersion());
    }

    @Nonnull
    public static Builder builder() {
        return new Builder();
    }

    @Nonnull
    public static Optional<Version> supportedVersion(@Nullable String value) {
        return SUPPORTED_VERSIONS.stream()
                .filter(version -> version.getVersionString().equals(value))
                .findFirst();
    }

    @Nonnull
    public Optional<Path> getProjectDirectory() {
        return Optional.ofNullable(projectDirectory);
    }

    @Nonnull
    public Optional<PackageURL> getSubject() {
        return Optional.ofNullable(subject);
    }

    /** These options, to change some of them. */
    @Nonnull
    public Builder toBuilder() {
        return new Builder()
                .projectDirectory(projectDirectory)
                .subject(subject)
                .behaviorsEnabled(behaviorsEnabled)
                .specVersion(specVersion);
    }

    public static final class Builder {
        @Nullable private Path projectDirectory;
        @Nullable private PackageURL subject;
        private boolean behaviorsEnabled;
        @Nonnull private Version specVersion = SUPPORTED_VERSIONS.getLast();

        private Builder() {}

        @Nonnull
        public Builder projectDirectory(@Nullable Path projectDirectory) {
            this.projectDirectory = projectDirectory;
            return this;
        }

        @Nonnull
        public Builder subject(@Nullable PackageURL subject) {
            this.subject = subject;
            return this;
        }

        @Nonnull
        public Builder behaviorsEnabled(boolean behaviorsEnabled) {
            this.behaviorsEnabled = behaviorsEnabled;
            return this;
        }

        @Nonnull
        public Builder specVersion(@Nonnull Version specVersion) {
            this.specVersion = specVersion;
            return this;
        }

        @Nonnull
        public CBOMOptions build() {
            return new CBOMOptions(projectDirectory, subject, behaviorsEnabled, specVersion);
        }
    }
}
