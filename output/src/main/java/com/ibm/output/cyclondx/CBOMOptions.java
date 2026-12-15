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
import com.ibm.output.Constants;
import java.nio.file.Path;
import java.util.Objects;
import java.util.Optional;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;
import org.cyclonedx.model.LifecycleChoice;

/**
 * How a caller configures a CBOM, independent of the CycloneDX version it is written in. The caller
 * that creates the output file sets them, because only it knows what was scanned and where.
 *
 * @param projectDirectory the root evidence locations are made relative to, or {@code null} to keep
 *     the locations the scanners supply
 * @param subject the package URL of the software the CBOM describes, or {@code null} to name none
 * @param behaviorsEnabled whether to annotate the CBOM with the security behaviors of its findings,
 *     an experimental feature
 * @param phase the single lifecycle phase the findings describe
 * @param tool the tool that produced the CBOM
 */
public record CBOMOptions(
        @Nullable Path projectDirectory,
        @Nullable PackageURL subject,
        boolean behaviorsEnabled,
        @Nonnull LifecycleChoice.Phase phase,
        @Nonnull Tool tool) {

    /** A source scan by the plugin, with no project root, subject or behaviors. */
    public static final CBOMOptions DEFAULT =
            new CBOMOptions(
                    null,
                    null,
                    false,
                    LifecycleChoice.Phase.BUILD,
                    new Tool(
                            Constants.SCANNER_NAME,
                            Constants.SCANNER_VENDOR,
                            Constants.SCANNER_VERSION));

    public CBOMOptions {
        Objects.requireNonNull(phase, "phase");
        Objects.requireNonNull(tool, "tool");
    }

    /** Use the source scanner's phase and tool. */
    public CBOMOptions(
            @Nullable Path projectDirectory,
            @Nullable PackageURL subject,
            boolean behaviorsEnabled) {
        this(projectDirectory, subject, behaviorsEnabled, DEFAULT.phase(), DEFAULT.tool());
    }

    /** The producer's identity, with a version if known. */
    public record Tool(@Nonnull String name, @Nonnull String vendor, @Nullable String version) {
        public Tool {
            Objects.requireNonNull(name, "name");
            Objects.requireNonNull(vendor, "vendor");
        }
    }

    @Nonnull
    public static Builder builder() {
        return new Builder();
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
                .phase(phase)
                .tool(tool);
    }

    public static final class Builder {
        @Nullable private Path projectDirectory;
        @Nullable private PackageURL subject;
        private boolean behaviorsEnabled;
        @Nonnull private LifecycleChoice.Phase phase = DEFAULT.phase();
        @Nonnull private Tool tool = DEFAULT.tool();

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
        public Builder phase(@Nonnull LifecycleChoice.Phase phase) {
            this.phase = phase;
            return this;
        }

        @Nonnull
        public Builder tool(@Nonnull Tool tool) {
            this.tool = tool;
            return this;
        }

        @Nonnull
        public CBOMOptions build() {
            return new CBOMOptions(projectDirectory, subject, behaviorsEnabled, phase, tool);
        }
    }
}
