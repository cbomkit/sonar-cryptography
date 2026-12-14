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
import java.nio.file.Path;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;

/** Source locations for standalone scans and SonarQube analyses. */
public final class EvidencePath {
    private EvidencePath() {}

    @Nonnull
    public static String forSource(
            @Nonnull URI source, @Nonnull String sonarPath, @Nullable Path projectDirectory) {
        String path = source.getPath();
        if (path == null || path.isEmpty()) {
            return source.toString();
        }
        if (!"file".equalsIgnoreCase(source.getScheme())) {
            return path;
        }
        if (projectDirectory != null) {
            try {
                return relativeTo(projectDirectory, Path.of(source));
            } catch (IllegalArgumentException ignored) {
                // An analyzer URI need not identify a file on this filesystem.
                return path;
            }
        }

        // Sonar's InputFile and PythonFile render the project path, whereas relativePath()
        // can be module-relative. Only use a rendering that matches the actual source.
        if (!sonarPath.isEmpty() && !sonarPath.startsWith("/") && path.endsWith("/" + sonarPath)) {
            return sonarPath;
        }
        return path;
    }

    /** Compare logical path segments without resolving symbolic links. */
    @Nonnull
    public static String relativeTo(@Nonnull Path projectDirectory, @Nonnull Path source) {
        Path root = projectDirectory.toAbsolutePath().normalize();
        Path file = source.normalize();
        Path location = file.startsWith(root) ? root.relativize(file) : file;
        return location.toString().replace(File.separatorChar, '/');
    }
}
