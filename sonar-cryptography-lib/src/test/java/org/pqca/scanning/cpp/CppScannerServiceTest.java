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
package org.pqca.scanning.cpp;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.ibm.output.cyclondx.CBOMOutputFile;
import com.ibm.plugin.CxxAggregator;
import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.cyclonedx.model.Component;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.pqca.errors.ClientDisconnected;
import org.pqca.indexing.cpp.CppIndexService;
import org.pqca.progress.ProgressMessage;
import org.pqca.progress.ProgressMessageType;
import org.pqca.scanning.CBOM;
import org.pqca.scanning.Language;
import org.pqca.scanning.LanguageAdapter;
import org.pqca.scanning.ScanResultDTO;
import org.pqca.scanning.SourceModule;
import org.pqca.utils.AssertableCBOM;

class CppScannerServiceTest {
    private static final File ROOT = new File("src/test/files");

    @Test
    void acceptsMixedCaseHeadersWithoutWalkingTheModule(@TempDir Path root) throws Exception {
        // Use the same layout as the CLI's CMake checkout, including an omitted C source.
        Path directory = Files.createDirectory(root.resolve("cpp"));
        Files.createFile(directory.resolve("CMakeLists.txt"));
        Path header = Files.createDirectory(directory.resolve("include")).resolve("hash.HPP");
        Files.copy(ROOT.toPath().resolve("cpp/crypto/digest.hpp"), header);
        Files.copy(ROOT.toPath().resolve("cpp/digest.c"), directory.resolve("digest.c"));

        // The module base is cpp, but the evidence also includes its checkout prefix.
        var cpp = LanguageAdapter.bundled().get(Language.CPP);
        assertThat(cpp.isModule(directory)).isTrue();
        assertThat(cpp.accepts(header)).isTrue();
        var collected = new CBOMOutputFile();
        var result =
                cpp.scan(
                        root,
                        List.of(new SourceModule(directory, List.of(header))),
                        collected::add);
        assertThat(result.numberOfScannedFiles()).isOne();
        var report = new AssertableCBOM(new CBOM(collected.getBom()));
        assertThat(report.hasDetectionWithNameAt("SHA-384", "cpp/include/hash.HPP", 4)).isTrue();
        assertThat(collected.getBom().getComponents())
                .extracting(Component::getName)
                .containsExactly("SHA-384");
    }

    @Test
    void reportsSourcesAndHeadersRelativeToTheScannerRoot() throws Exception {
        List<SourceModule> modules = new CppIndexService(ROOT).index(Path.of("cpp"));
        List<ProgressMessage> progress = new ArrayList<>();
        var scanner = new CppScannerService(progress::add, ROOT);
        scanner.setLibraries("openssl@3.0");
        ScanResultDTO result = scanner.scan(modules);

        assertThat(result.numberOfScannedFiles()).isEqualTo(3);
        // Sonar counts the empty line after each fixture's final newline.
        assertThat(result.numberOfScannedLines()).isEqualTo(7 + 6 + 6);
        var report = new AssertableCBOM(result.cbom());
        report.hasNumberOfDetections(3);
        assertThat(report.hasDetectionWithNameAt("SHA-256", "cpp/digest.c", 4)).isTrue();
        assertThat(report.hasDetectionWithNameAt("SHA-384", "cpp/crypto/digest.hpp", 4)).isTrue();
        assertThat(report.hasDetectionWithNameAt("AES-256-GCM", "cpp/crypto/cipher.cpp", 5))
                .isTrue();
        assertThat(progress)
                .filteredOn(message -> message.type() == ProgressMessageType.DETECTION)
                .extracting(ProgressMessage::message)
                .anySatisfy(message ->
                        assertThat(message).contains("\"location\":\"cpp/crypto/cipher.cpp\""));
    }

    @Test
    void stopsAtTheNextModuleWhenTheCollectorFails() throws ClientDisconnected {
        // The indexer finds two modules. A failing collector stops the scan after the first.
        List<ProgressMessage> progress = new ArrayList<>();
        var scanner = new CppScannerService(progress::add, ROOT);
        var modules = new CppIndexService(ROOT).index(Path.of("cpp"));
        assertThat(modules).hasSize(2);
        var failure = new IllegalStateException("collector closed");
        assertThatThrownBy(() ->
                        scanner.scan(
                                modules,
                                nodes -> {
                                    throw failure;
                                }))
                .isSameAs(failure);

        // The second module never starts, and the analyzer has released its state.
        assertThat(progress)
                .filteredOn(message -> message.type() == ProgressMessageType.LABEL)
                .extracting(ProgressMessage::message)
                .anyMatch(message -> message.contains("(1/2)"))
                .noneMatch(message -> message.contains("(2/2)"));
        assertThat(CxxAggregator.getDetectedNodes()).isEmpty();
    }

    @Test
    void filtersByOpenSslReleaseAndSendsEachFindingToTheCaller() throws Exception {
        List<SourceModule> modules = new CppIndexService(ROOT).index(Path.of("cpp"));
        var scanner = new CppScannerService(ROOT);
        scanner.setLibraries("openssl@1.1.1");
        var collected = new CBOMOutputFile();
        ScanResultDTO result = scanner.scan(modules, collected::add);

        assertThat(result.cbom()).isNull();
        assertThat(collected.getBom().getComponents())
                .extracting(Component::getName)
                .containsExactlyInAnyOrder("SHA-256", "SHA-384");
        var report = new AssertableCBOM(new CBOM(collected.getBom()));
        assertThat(report.hasDetectionWithNameAt("SHA-384", "cpp/crypto/digest.hpp", 4)).isTrue();

        // A new scan with no release filter also finds OpenSSL 3's EVP_CIPHER_fetch.
        var all = new CppScannerService(ROOT).scan(modules);
        assertThat(all.cbom().cycloneDXbom().getComponents())
                .extracting(Component::getName)
                .containsExactlyInAnyOrder("SHA-256", "SHA-384", "AES-256-GCM");
    }
}
