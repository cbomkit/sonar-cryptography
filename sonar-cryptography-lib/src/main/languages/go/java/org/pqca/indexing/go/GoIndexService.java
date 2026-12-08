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
package org.pqca.indexing.go;

import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import org.pqca.indexing.IndexingService;
import org.pqca.progress.IProgressDispatcher;

public final class GoIndexService extends IndexingService {
    public GoIndexService(@Nonnull File baseDirectory) {
        this(null, baseDirectory);
    }

    public GoIndexService(
            @Nullable IProgressDispatcher progressDispatcher, @Nonnull File baseDirectory) {
        super(progressDispatcher, baseDirectory, "go", ".go");
        setExcludePatterns(null);
    }

    @Override
    public void setExcludePatterns(@Nullable List<String> patterns) {
        super.setExcludePatterns(
                patterns == null ? List.of("(^|[/\\\\])test[/\\\\]", "_test\\.go$") : patterns);
    }

    @Override
    public boolean isModule(@Nonnull File directory) {
        return getMainBuildTypeFromModuleDirectory(directory) != null;
    }

    @Override
    public boolean isLanguageFile(@Nonnull File file) {
        return super.isLanguageFile(file) || isGoModuleFile(file);
    }

    @Override
    public String getLanguage(File file) {
        return isGoModuleFile(file) ? "gomod" : super.getLanguage(file);
    }

    @Override
    @Nullable public GoBuildType getMainBuildTypeFromModuleDirectory(@Nonnull File directory) {
        // Prefer the Go module marker in repositories with more than one build system.
        Path path = directory.toPath();
        if (Files.isRegularFile(path.resolve("go.mod"))) {
            return GoBuildType.GO;
        }

        // Retain support for Go sources inside Maven and Gradle project roots.
        if (Files.isRegularFile(path.resolve("pom.xml"))) {
            return GoBuildType.MAVEN;
        }
        if (Files.isRegularFile(path.resolve("build.gradle"))
                || Files.isRegularFile(path.resolve("build.gradle.kts"))) {
            return GoBuildType.GRADLE;
        }
        return null;
    }

    private static boolean isGoModuleFile(File file) {
        return file.getName().equals("go.mod");
    }
}
