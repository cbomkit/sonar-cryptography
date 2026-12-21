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
package org.pqca.scanning;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assertions.fail;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class LanguageAdapterTest {
    private static final Map<Language, String> SOURCES =
            Map.of(
                    Language.JAVA, "ExampleTest.java",
                    Language.PYTHON, "test_example.py",
                    Language.CSHARP, "ExampleTests.cs",
                    Language.GO, "example_test.go",
                    Language.CPP, "example.HpP");

    @Test
    void discoversExactlyTheCompiledLanguagesAndRecognizesFilesByName() {
        // Check the compiled packages independently of the generated registry.
        var adapters = LanguageAdapter.bundled();
        assertThat(adapters).isNotEmpty();
        for (Language language : Language.values()) {
            String id = language.name().toLowerCase(Locale.ROOT);
            boolean present = getClass().getResource("/org/pqca/scanning/" + id + "/") != null;
            assertThat(adapters.containsKey(language)).as(id).isEqualTo(present);
        }

        // These paths need not exist and would normally be excluded by the indexers.
        adapters.forEach((language, adapter) -> {
            SOURCES.forEach((owner, name) ->
                    assertThat(adapter.accepts(Path.of("tests", name)))
                            .as(name)
                            .isEqualTo(owner == language));
            assertThat(adapter.accepts(Path.of("README.md"))).isFalse();
        });
        assertThatThrownBy(adapters::clear).isInstanceOf(UnsupportedOperationException.class);
    }

    @Test
    void recognizesModuleMarkersWithoutIndexingSources(@TempDir Path root) throws IOException {
        // These checks use only the selected language's own build markers.
        var markers =
                Map.of(
                        Language.JAVA, "build.gradle.kts",
                        Language.PYTHON, "setup.cfg",
                        Language.CSHARP, "app.csproj",
                        Language.GO, "go.mod",
                        Language.CPP, "GNUmakefile");

        // The build file can be present before the first source is selected.
        for (var entry : LanguageAdapter.bundled().entrySet()) {
            Language language = entry.getKey();
            LanguageAdapter adapter = entry.getValue();
            Path directory = Files.createDirectories(root.resolve(language.name()).resolve("app"));
            assertThat(adapter.isModule(directory)).as(language.name()).isFalse();
            Files.createFile(directory.resolve(markers.get(language)));

            // A Gradle parent with no src directory is only an aggregator.
            if (language == Language.JAVA) {
                assertThat(adapter.isModule(directory)).isFalse();
                Files.createDirectory(directory.resolve("src"));
            }
            assertThat(adapter.isModule(directory)).as(language.name()).isTrue();
        }
    }

    @Test
    void rejectsInvalidSelectionsBeforeSendingFindings(@TempDir Path root) throws IOException {
        // Exercise the common checks in every custom build.
        var entry = LanguageAdapter.bundled().entrySet().iterator().next();
        LanguageAdapter adapter = entry.getValue();
        Path child = Files.createDirectory(root.resolve("app"));
        Path file = Files.createFile(child.resolve(SOURCES.get(entry.getKey())));
        SourceModule module = new SourceModule(child, List.of(file));
        SourceModule duplicate =
                new SourceModule(
                        root, List.of(child.resolve("../app").resolve(file.getFileName())));

        // No invalid selection may silently omit a path or scan the same file twice.
        for (SourceModule invalid :
                List.of(
                        new SourceModule(Path.of("."), List.of()),
                        new SourceModule(root.resolve("../outside"), List.of()),
                        new SourceModule(
                                child,
                                List.of(root.resolve("app-other").resolve(file.getFileName()))),
                        new SourceModule(root, List.of(file.getFileName())),
                        new SourceModule(root, List.of(root.resolve("README.md"))),
                        duplicate)) {
            assertThatIllegalArgumentException()
                    .isThrownBy(() ->
                            adapter.scan(
                                    root,
                                    List.of(module, invalid),
                                    nodes -> fail("Unexpected finding")));
        }

        // Reading a supplied source is mandatory, even if it disappeared since the walk.
        Files.delete(file);
        assertThatThrownBy(() ->
                        adapter.scan(root, List.of(module), nodes -> fail("Unexpected finding")))
                .isInstanceOf(IOException.class)
                .hasMessageContaining(file.toString());
    }

    @Test
    void emptyModulesProduceNoFindings(@TempDir Path root) throws Exception {
        for (LanguageAdapter adapter : LanguageAdapter.bundled().values()) {
            var result =
                    adapter.scan(
                            root,
                            List.of(new SourceModule(root, List.of())),
                            nodes -> fail("Unexpected finding"));
            assertThat(result.numberOfScannedFiles()).isZero();
            assertThat(result.numberOfScannedLines()).isZero();
            assertThat(result.cbom()).isNull();
        }
    }
}
