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

import com.ibm.mapper.model.INode;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.stream.Collectors;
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

    /** A finding in each language, so a scan that runs too early would deliver it. */
    private static final Map<Language, String> FINDINGS =
            Map.of(
                    Language.JAVA,
                    """
                    import java.security.MessageDigest;
                    class ExampleTest {
                        Object digest() throws Exception { return MessageDigest.getInstance("SHA-256"); }
                    }
                    """,
                    Language.PYTHON,
                    """
                    from cryptography.fernet import Fernet

                    key = Fernet.generate_key()
                    """,
                    Language.CSHARP,
                    """
                    using System.Security.Cryptography;

                    class ExampleTests {
                        public void Digest() { var hash = SHA512.Create(); }
                    }
                    """,
                    Language.GO,
                    """
                    package example

                    import "crypto/sha256"

                    func digest(source []byte) [32]byte {
                    	return sha256.Sum256(source)
                    }
                    """,
                    Language.CPP,
                    """
                    #include <openssl/evp.h>

                    const EVP_MD *digest(void) {
                        return EVP_sha256();
                    }
                    """);

    @Test
    void discoversExactlyTheSelectedLanguagesAndRecognizesFilesByName() {
        // Compare with the selection the build passed to the tests, not with the classpath.
        var adapters = LanguageAdapter.bundled();
        String selected = System.getProperty("library.languages");
        assertThat(selected).as("library.languages").isNotBlank();
        assertThat(adapters.keySet())
                .isEqualTo(
                        Arrays.stream(selected.split(","))
                                .map(id -> Language.valueOf(id.toUpperCase(Locale.ROOT)))
                                .collect(Collectors.toSet()));

        // These paths need not exist and would normally be excluded by the indexers.
        adapters.forEach((language, adapter) -> {
            SOURCES.forEach((owner, name) ->
                    assertThat(adapter.accepts(Path.of("tests", name)))
                            .as(name)
                            .isEqualTo(owner == language));
            assertThat(adapter.accepts(Path.of("README.md"))).isFalse();
            assertThat(adapter.accepts(Path.of("/"))).isFalse();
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
        for (var entry : LanguageAdapter.bundled().entrySet()) {
            // Each selection also contains a valid file that the analyzer would report on.
            LanguageAdapter adapter = entry.getValue();
            Path checkout = Files.createDirectory(root.resolve(entry.getKey().name()));
            Path child = Files.createDirectory(checkout.resolve("app"));
            Path file =
                    Files.writeString(
                            child.resolve(SOURCES.get(entry.getKey())),
                            FINDINGS.get(entry.getKey()));
            SourceModule module = new SourceModule(child, List.of(file));
            SourceModule duplicate =
                    new SourceModule(
                            checkout, List.of(child.resolve("../app").resolve(file.getFileName())));

            // No invalid selection may silently omit a path or scan the same file twice.
            List<List<INode>> delivered = new ArrayList<>();
            for (SourceModule invalid :
                    List.of(
                            new SourceModule(Path.of("."), List.of()),
                            new SourceModule(checkout.resolve("../outside"), List.of()),
                            new SourceModule(child.resolve("."), List.of()),
                            new SourceModule(
                                    child,
                                    List.of(
                                            checkout.resolve("app-other")
                                                    .resolve(file.getFileName()))),
                            new SourceModule(checkout, List.of(file.getFileName())),
                            new SourceModule(checkout, List.of(checkout.resolve("README.md"))),
                            duplicate)) {
                assertThatIllegalArgumentException()
                        .as(invalid.toString())
                        .isThrownBy(() ->
                                adapter.scan(checkout, List.of(module, invalid), delivered::add));
            }

            // A relative root would resolve against the working directory.
            assertThatIllegalArgumentException()
                    .isThrownBy(() -> adapter.scan(Path.of("."), List.of(), delivered::add))
                    .withMessageContaining("absolute");

            // Reading a supplied source is mandatory, even if it disappeared since the walk.
            Path missing = child.resolve("missing-" + file.getFileName());
            assertThatThrownBy(() ->
                            adapter.scan(
                                    checkout,
                                    List.of(new SourceModule(child, List.of(file, missing))),
                                    delivered::add))
                    .isInstanceOf(IOException.class)
                    .hasMessageContaining(missing.toString());
            assertThat(delivered).as(entry.getKey().name()).isEmpty();

            // The valid file on its own is reported, so the checks above are meaningful.
            adapter.scan(checkout, List.of(module), delivered::add);
            assertThat(delivered).as(entry.getKey().name()).isNotEmpty();
        }
    }

    @Test
    void appliesTheLibrarySelectionToEachScan(@TempDir Path root) throws IOException {
        // A selection with an unknown library is rejected before any file is read.
        for (LanguageAdapter adapter : LanguageAdapter.bundled().values()) {
            assertThatIllegalArgumentException()
                    .isThrownBy(() ->
                            adapter.scan(
                                    root,
                                    List.of(new SourceModule(root, List.of())),
                                    nodes -> {},
                                    "no-such-library@1.0"))
                    .withMessageContaining("no-such-library");
        }
    }

    @Test
    void emptyModulesProduceNoFindings(@TempDir Path root) throws Exception {
        for (LanguageAdapter adapter : LanguageAdapter.bundled().values()) {
            List<List<INode>> delivered = new ArrayList<>();
            var result =
                    adapter.scan(root, List.of(new SourceModule(root, List.of())), delivered::add);
            assertThat(result.numberOfScannedFiles()).isZero();
            assertThat(result.numberOfScannedLines()).isZero();
            assertThat(result.cbom()).isNull();
            assertThat(delivered).isEmpty();
        }
    }
}
