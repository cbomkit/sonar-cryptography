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
package org.pqca.indexing.java;

import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.io.File;
import java.util.List;
import org.pqca.indexing.IBuildType;
import org.pqca.indexing.IndexingService;
import org.pqca.progress.IProgressDispatcher;
import org.pqca.scanning.Language;
import org.pqca.scanning.LanguageAdapter;
import org.pqca.scanning.java.JavaFiles;

/**
 * @deprecated Use {@link LanguageAdapter#bundled()} with {@link Language#JAVA} to scan selected
 *     files.
 */
@Deprecated(since = "2.1.0")
public final class JavaIndexService extends IndexingService {

    public JavaIndexService(@Nonnull File baseDirectory) {
        this(null, baseDirectory);
    }

    public JavaIndexService(
            @Nullable IProgressDispatcher progressDispatcher, @Nonnull File baseDirectory) {
        super(progressDispatcher, baseDirectory, new JavaFiles(), ".java");
        this.setExcludePatterns(null);
    }

    @Override
    public void setExcludePatterns(@Nullable List<String> patterns) {
        if (patterns == null) {
            super.setExcludePatterns(
                    List.of(
                            "src/test/",
                            "/package-info\\.java$",
                            "/module-info\\.java$",
                            "Test\\.java$"));
        } else {
            super.setExcludePatterns(patterns);
        }
    }

    @Override
    @Nullable public IBuildType getMainBuildTypeFromModuleDirectory(@Nonnull File directory) {
        // Prefer Maven if both build systems are present.
        if (new File(directory, "pom.xml").isFile()) {
            return JavaBuildType.MAVEN;
        }

        // Gradle supports Groovy and Kotlin build scripts.
        if (new File(directory, "build.gradle").isFile()
                || new File(directory, "build.gradle.kts").isFile()) {
            return JavaBuildType.GRADLE;
        }
        return null;
    }
}
