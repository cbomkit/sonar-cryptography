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
package org.pqca.scanning.go;

import jakarta.annotation.Nonnull;
import java.nio.file.Path;
import org.pqca.scanning.LanguageFiles;

/** Go sources and the {@code go.mod} module metadata the analyzer reads with them. */
public final class GoFiles extends LanguageFiles {
    private static final String MANIFEST = "go.mod";

    public GoFiles() {
        super("go", name -> name.endsWith(".go") || MANIFEST.equals(name));
    }

    @Override
    @Nonnull
    protected String languageKey(@Nonnull String fileName) {
        return MANIFEST.equals(fileName) ? "gomod" : super.languageKey(fileName);
    }

    /** Go modules, and Go sources inside Maven or Gradle projects. */
    @Override
    public boolean isModule(@Nonnull Path directory) {
        return hasFile(directory, MANIFEST, "pom.xml", "build.gradle", "build.gradle.kts");
    }
}
