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
package org.pqca.scanning.csharp;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class CSharpFilesTest {
    private static final CSharpFiles FILES = new CSharpFiles();

    @Test
    void acceptsOnlyLowerCaseCsSources() {
        assertThat(FILES.isInput("Hash.cs")).isTrue();
        for (String name : new String[] {"Hash.CS", "Hash.csx", "App.csproj", "App.sln", "cs"}) {
            assertThat(FILES.isInput(name)).as(name).isFalse();
        }
    }

    @Test
    void requiresAProjectFileNamedAfterTheDirectory(@TempDir Path root) throws IOException {
        // A solution or another project's file does not make the directory a module.
        Path app = Files.createDirectory(root.resolve("app"));
        Files.createFile(app.resolve("Other.csproj"));
        Files.createFile(app.resolve("app.sln"));
        assertThat(FILES.isModule(app)).isFalse();

        Files.createFile(app.resolve("app.csproj"));
        assertThat(FILES.isModule(app)).isTrue();
        assertThat(FILES.isModule(root.getRoot())).isFalse();
    }
}
