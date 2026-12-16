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
import java.io.File;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.cyclonedx.model.Component;
import org.junit.jupiter.api.Test;
import org.pqca.errors.ClientDisconnected;
import org.pqca.indexing.ProjectModule;
import org.pqca.indexing.cpp.CppIndexService;
import org.pqca.progress.ProgressMessage;
import org.pqca.progress.ProgressMessageType;
import org.pqca.scanning.CBOM;
import org.pqca.scanning.ScanResultDTO;
import org.pqca.utils.AssertableCBOM;
import org.sonar.api.batch.fs.InputFile;

class CppScannerServiceTest {
    private static final File ROOT = new File("src/test/files");

    @Test
    void reportsSourcesAndHeadersRelativeToTheScannerRoot() throws ClientDisconnected {
        List<ProjectModule> modules = new CppIndexService(ROOT).index(Path.of("cpp"));
        List<ProgressMessage> progress = new ArrayList<>();
        var scanner = new CppScannerService(progress::add, ROOT);
        scanner.setLibraries("openssl@3.0");
        ScanResultDTO result = scanner.scan(modules);

        assertThat(result.numberOfScannedFiles()).isEqualTo(3);
        assertThat(result.numberOfScannedLines())
                .isEqualTo(
                        modules.stream()
                                .flatMap(module -> module.inputFileList().stream())
                                .mapToInt(InputFile::lines)
                                .sum());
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
    void propagatesCollectorFailures() throws ClientDisconnected {
        var scanner = new CppScannerService(ROOT);
        var modules = new CppIndexService(ROOT).index(Path.of("cpp"));
        var failure = new IllegalStateException("collector closed");
        assertThatThrownBy(() ->
                        scanner.scan(
                                modules,
                                nodes -> {
                                    throw failure;
                                }))
                .hasRootCause(failure);
    }

    @Test
    void filtersByOpenSslReleaseAndSendsEachFindingToTheCaller() throws ClientDisconnected {
        List<ProjectModule> modules = new CppIndexService(ROOT).index(Path.of("cpp"));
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
