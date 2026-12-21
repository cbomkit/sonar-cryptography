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
package org.pqca.indexing.go;

import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.io.File;
import org.pqca.scanning.LanguageFiles;

public final class GoFiles extends LanguageFiles {
    private static final String MANIFEST = "go.mod";

    public GoFiles() {
        super("go", name -> name.endsWith(".go") || MANIFEST.equals(name));
    }

    @Override
    @Nonnull
    protected String languageKey(@Nonnull File file) {
        return MANIFEST.equals(file.getName()) ? "gomod" : super.languageKey(file);
    }

    @Override
    public boolean isModule(@Nonnull File directory) {
        return buildType(directory) != null;
    }

    @Nullable static GoBuildType buildType(@Nonnull File directory) {
        // Prefer the Go module marker in repositories with more than one build system.
        if (new File(directory, MANIFEST).isFile()) {
            return GoBuildType.GO;
        }

        // Retain support for Go sources inside Maven and Gradle project roots.
        if (new File(directory, "pom.xml").isFile()) {
            return GoBuildType.MAVEN;
        }
        if (new File(directory, "build.gradle").isFile()
                || new File(directory, "build.gradle.kts").isFile()) {
            return GoBuildType.GRADLE;
        }
        return null;
    }
}
