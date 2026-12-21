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

import static java.nio.charset.StandardCharsets.ISO_8859_1;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.ibm.mapper.model.INode;
import com.ibm.output.cyclondx.CBOMOutputFile;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.jar.JarEntry;
import java.util.jar.JarOutputStream;
import javax.tools.ToolProvider;
import org.cyclonedx.model.Component;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.pqca.scanning.CBOM;
import org.pqca.scanning.Language;
import org.pqca.scanning.LanguageAdapter;
import org.pqca.scanning.SourceModule;
import org.pqca.utils.AssertableCBOM;

class JavaLanguageAdapterTest {
    private static final LanguageAdapter JAVA = LanguageAdapter.bundled().get(Language.JAVA);

    @Test
    void analyzesOnlyTheSuppliedLooseAndTestSourcesOnce(@TempDir Path root) throws Exception {
        // A fresh walk would pick up the neighbor and normally exclude the test.
        String source =
                """
                import java.security.MessageDigest;
                class %s { // café
                    MessageDigest hash() throws Exception { return MessageDigest.getInstance("%s"); }
                }
                """;
        Path loose =
                Files.writeString(root.resolve("Loose.java"), source.formatted("Loose", "SHA-256"));
        Path tests = Files.createDirectories(root.resolve("src/test"));
        Path test =
                Files.writeString(
                        tests.resolve("HashTest.java"),
                        source.formatted("HashTest", "SHA-384"),
                        ISO_8859_1);
        Files.writeString(root.resolve("Omitted.java"), source.formatted("Omitted", "SHA-512"));

        // Count raw callbacks before the report can merge repeated findings.
        List<List<INode>> findings = new ArrayList<>();
        var result =
                JAVA.scan(
                        root, List.of(new SourceModule(root, List.of(loose, test))), findings::add);
        assertThat(result.numberOfScannedFiles()).isEqualTo(2);
        assertThat(findings).hasSize(2);

        // Both findings retain their exact checkout-relative paths.
        var collected = new CBOMOutputFile();
        findings.forEach(collected::add);
        var report = new AssertableCBOM(new CBOM(collected.getBom()));
        assertThat(report.hasDetectionWithNameAt("SHA-256", "Loose.java", 3)).isTrue();
        assertThat(report.hasDetectionWithNameAt("SHA-384", "src/test/HashTest.java", 3)).isTrue();
        assertThat(collected.getBom().getComponents())
                .extracting(Component::getName)
                .doesNotContain("SHA-512");
    }

    @Test
    void reportsTheFirstCollectorFailureEvenWhenTheAnalyzerHandlesIt() {
        // Provide two findings so we can detect a second call after the collector has failed.
        Path root = Path.of("src/test/files/checkout").toAbsolutePath();
        var modules =
                List.of(
                        new SourceModule(
                                root.resolve("first"),
                                List.of(root.resolve("first/src/Hash.java"))),
                        new SourceModule(
                                root.resolve("second"),
                                List.of(root.resolve("second/src/Hash.java"))));
        var failure = new IllegalStateException("collector closed");
        List<List<INode>> calls = new ArrayList<>();

        // Propagate the original exception to the caller, outside SonarJava's rule handling.
        assertThatThrownBy(() ->
                        JAVA.scan(
                                root,
                                modules,
                                nodes -> {
                                    calls.add(nodes);
                                    throw failure;
                                }))
                .isSameAs(failure);
        assertThat(calls).hasSize(1);
    }

    @ParameterizedTest
    @ValueSource(strings = {"jar", "zip"})
    void usesOnlySuppliedArchivesForTypeResolution(String extension, @TempDir Path temp)
            throws Exception {
        // Keep the stub's source and compiled classes outside the checkout.
        Path fixture = Path.of("src/test/files/java/bouncycastle/src/main/java");
        String stub = "org/bouncycastle/crypto/signers/MLDSASigner";
        Path classes = Files.createDirectory(temp.resolve("classes"));
        assertThat(
                        ToolProvider.getSystemJavaCompiler()
                                .run(
                                        null,
                                        null,
                                        null,
                                        "-d",
                                        classes.toString(),
                                        fixture.resolve(stub + ".java").toString()))
                .isZero();

        // Include characters that Sonar normally treats as separators or globs.
        Path root = Files.createDirectory(temp.resolve("checkout"));
        Path source = Files.copy(fixture.resolve("BcCrypto.java"), root.resolve("BcCrypto.java"));
        Path archive =
                Files.createDirectory(root.resolve("lib")).resolve("bc[1],stub." + extension);
        try (var jar = new JarOutputStream(Files.newOutputStream(archive))) {
            jar.putNextEntry(new JarEntry(stub + ".class"));
            Files.copy(classes.resolve(stub + ".class"), jar);
        }

        // An archive in another module still resolves MLDSASigner for the source.
        assertThat(JAVA.accepts(archive)).isTrue();
        var sources = new SourceModule(root, List.of(source));
        var libraries = new SourceModule(archive.getParent(), List.of(archive));
        var modules = List.of(sources, libraries);
        var collected = new CBOMOutputFile();
        var result = JAVA.scan(root, modules, collected::add);
        assertThat(result.numberOfScannedFiles()).isOne();
        assertThat(collected.getBom().getComponents())
                .extracting(Component::getName)
                .containsExactly("ML-DSA");

        // A directly configured scanner sees the same inputs and counts as the adapter.
        var scanner = new JavaScannerService(root.toFile());
        var direct = scanner.scan(modules);
        assertThat(direct.numberOfScannedFiles()).isEqualTo(result.numberOfScannedFiles());
        assertThat(direct.numberOfScannedLines()).isEqualTo(result.numberOfScannedLines());
        assertThat(direct.cbom().cycloneDXbom().getComponents())
                .extracting(Component::getName)
                .containsExactly("ML-DSA");

        // Reusing the scanner must neither retain the archive nor rediscover it on disk.
        var omitted = new CBOMOutputFile();
        scanner.scan(List.of(sources), omitted::add);
        JAVA.scan(root, List.of(sources), omitted::add);
        assertThat(omitted.getBom().getComponents()).isEmpty();
    }
}
