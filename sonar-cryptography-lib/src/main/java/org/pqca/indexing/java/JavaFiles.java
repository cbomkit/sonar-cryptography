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
package org.pqca.indexing.java;

import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.io.File;
import org.pqca.scanning.LanguageFiles;

public final class JavaFiles extends LanguageFiles {
    public JavaFiles() {
        super("java", name -> name.endsWith(".java"));
    }

    @Override
    protected boolean isArchive(@Nonnull File file) {
        String name = file.getName();
        return name.endsWith(".jar") || name.endsWith(".zip");
    }

    @Override
    public boolean isModule(@Nonnull File directory) {
        // A build file alone can belong to a parent that only aggregates modules.
        return new File(directory, "src").exists() && buildType(directory) != null;
    }

    @Nullable static JavaBuildType buildType(@Nonnull File directory) {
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
