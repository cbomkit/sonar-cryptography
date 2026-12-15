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
package com.ibm.engine.language;

import java.io.File;
import java.net.URI;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;

/** Source locations for standalone scans and SonarQube analyses. */
public final class EvidencePath {
    private EvidencePath() {}

    /** Plugin findings keep their absolute paths until the project-level post-job runs. */
    @Nonnull
    public static String forSource(@Nonnull URI source, @Nullable Path projectDirectory) {
        if ("file".equalsIgnoreCase(source.getScheme())) {
            try {
                Path sourcePath = Path.of(source);
                return projectDirectory == null
                        ? sourcePath.toString()
                        : relativeTo(projectDirectory, sourcePath);
            } catch (IllegalArgumentException ignored) {
                // Fall back to the URI path for sources outside the local filesystem.
            }
        }
        String path = source.getPath();
        return path == null || path.isEmpty() ? source.toString() : path;
    }

    /** Preserve relative paths and non-file locations supplied by a collector. */
    @Nonnull
    public static String forLocation(@Nonnull String location, @Nonnull Path projectDirectory) {
        try {
            Path file = Path.of(location);
            return file.isAbsolute() ? relativeTo(projectDirectory, file) : location;
        } catch (InvalidPathException ignored) {
            return location;
        }
    }

    /** Compare logical path segments without resolving symbolic links. */
    @Nonnull
    private static String relativeTo(@Nonnull Path projectDirectory, @Nonnull Path source) {
        Path root = projectDirectory.toAbsolutePath().normalize();
        Path file = source.normalize();
        Path location = file.startsWith(root) ? root.relativize(file) : file;
        return location.toString().replace(File.separatorChar, '/');
    }
}
