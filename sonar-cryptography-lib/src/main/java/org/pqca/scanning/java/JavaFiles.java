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
package org.pqca.scanning.java;

import jakarta.annotation.Nonnull;
import java.nio.file.Files;
import java.nio.file.Path;
import org.pqca.scanning.LanguageFiles;

/** Java sources, plus JARs and ZIPs that contribute classes for type resolution. */
public final class JavaFiles extends LanguageFiles {
    public JavaFiles() {
        super("java", name -> name.endsWith(".java"));
    }

    @Override
    protected boolean isArchive(@Nonnull String fileName) {
        return fileName.endsWith(".jar") || fileName.endsWith(".zip");
    }

    /** A Maven or Gradle project with sources. A build file alone may only aggregate modules. */
    @Override
    public boolean isModule(@Nonnull Path directory) {
        return Files.exists(directory.resolve("src"))
                && hasFile(directory, "pom.xml", "build.gradle", "build.gradle.kts");
    }
}
