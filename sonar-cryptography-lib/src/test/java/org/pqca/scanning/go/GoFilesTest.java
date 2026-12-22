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

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class GoFilesTest {
    private static final GoFiles FILES = new GoFiles();

    @Test
    void acceptsSourcesAndModuleMetadataUnderTheirOwnKeys() {
        assertThat(FILES.isInput("hash.go")).isTrue();
        assertThat(FILES.isInput("hash_test.go")).isTrue();
        assertThat(FILES.isInput("go.mod")).isTrue();
        assertThat(FILES.languageKey("hash.go")).isEqualTo("go");
        assertThat(FILES.languageKey("go.mod")).isEqualTo("gomod");

        // Checksums, other module files and upper-case names are not analyzer inputs.
        for (String name : new String[] {"go.sum", "go.work", "other.mod", "Hash.GO", "GO.MOD"}) {
            assertThat(FILES.isInput(name)).as(name).isFalse();
        }
    }

    @Test
    void recognizesGoModulesAndMavenOrGradleProjects(@TempDir Path root) throws IOException {
        for (String marker :
                new String[] {"go.mod", "pom.xml", "build.gradle", "build.gradle.kts"}) {
            Path module = Files.createDirectory(root.resolve("m-" + marker));
            assertThat(FILES.isModule(module)).as(marker).isFalse();
            Files.createFile(module.resolve(marker));
            assertThat(FILES.isModule(module)).as(marker).isTrue();
        }

        // go.sum alone does not make a module.
        Path sumOnly = Files.createDirectory(root.resolve("sum"));
        Files.createFile(sumOnly.resolve("go.sum"));
        assertThat(FILES.isModule(sumOnly)).isFalse();
    }
}
