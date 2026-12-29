/*
 * Sonar Cryptography Plugin
 * Copyright (C) 2025 PQCA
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
package org.pqca.scanning.python;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.tuple;
import static org.pqca.utils.ScannerAssertions.assertStopsAfterCollectorFailure;

import com.ibm.plugin.PythonAggregator;
import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.cyclonedx.model.Component;
import org.cyclonedx.model.component.evidence.Occurrence;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.pqca.indexing.python.PythonIndexService;
import org.pqca.scanning.ScanResultDTO;
import org.pqca.scanning.SourceModule;
import org.pqca.utils.AssertableCBOM;

class PythonScannerServiceTest {

    private static final String PY_TEST_BASE_DIR = "src/test/files/python/pyca";

    @Test
    void scansFernetAndItsAlgorithms() throws Exception {
        // Index the Python fixture containing a Fernet call.
        final File projectDirectory = new File(PY_TEST_BASE_DIR);
        final PythonIndexService pythonIndexService = new PythonIndexService(projectDirectory);
        final List<SourceModule> projectModules = pythonIndexService.index(null);
        assertThat(projectModules).hasSize(1);
        assertThat(projectModules.getFirst().files()).hasSize(1);

        // Run the standalone Python scanner against the indexed module.
        final PythonScannerService pythonScannerService =
                new PythonScannerService(projectDirectory);
        ScanResultDTO scanResult = pythonScannerService.scan(projectModules);

        // Verify the algorithms and key reported at the Fernet call site.
        assertThat(scanResult.numberOfScannedFiles()).isEqualTo(1);
        AssertableCBOM assertableCBOM = new AssertableCBOM(scanResult.cbom());
        assertableCBOM.hasNumberOfDetections(5);
        assertThat(PythonAggregator.getDetectedNodes()).isEmpty();

        assertThat(assertableCBOM.hasDetectionWithNameAt("SHA-256", "generate_key.py", 4)).isTrue();

        assertThat(assertableCBOM.hasDetectionWithNameAt("AES-128-CBC-PKCS7", "generate_key.py", 4))
                .isTrue();

        assertThat(assertableCBOM.hasDetectionWithNameAt("HMAC-SHA-256", "generate_key.py", 4))
                .isTrue();

        assertThat(assertableCBOM.hasDetectionWithNameAt("Fernet", "generate_key.py", 4)).isTrue();

        assertThat(assertableCBOM.hasDetectionWithNameAt("secret-key", "generate_key.py", 4))
                .isTrue();
    }

    @Test
    void runsThePycaRulesForASelectionThatListsCryptography() throws Exception {
        final File projectDirectory = new File(PY_TEST_BASE_DIR);
        final List<SourceModule> projectModules =
                new PythonIndexService(projectDirectory).index(null);

        // A selection with another language's library is tested in
        // LibrarySettingAcrossLanguagesTest.
        final PythonScannerService scanner = new PythonScannerService(projectDirectory);
        scanner.setLibraries("cryptography@44.0.0");
        new AssertableCBOM(scanner.scan(projectModules).cbom()).hasNumberOfDetections(5);
    }

    @Test
    void stopsAtTheNextModuleWhenTheCollectorFails(@TempDir Path root) throws Exception {
        // Two modules each contain a Fernet call. A failing collector stops after the first.
        Path fixture = Path.of(PY_TEST_BASE_DIR, "generate_key.py");
        List<SourceModule> modules = new ArrayList<>();
        for (String name : List.of("first", "second")) {
            Path directory = Files.createDirectory(root.resolve(name));
            Path source = Files.copy(fixture, directory.resolve("generate_key.py"));
            modules.add(new SourceModule(directory, List.of(source)));
        }

        // Check that the analyzer stops and releases its state.
        assertStopsAfterCollectorFailure(new PythonScannerService(root.toFile()), modules);
        assertThat(PythonAggregator.getDetectedNodes()).isEmpty();
    }

    @Test
    void skipsAFileThatCannotBeParsed(@TempDir Path root) throws Exception {
        // The broken file comes first, in the same module as a valid file.
        Path broken = Files.writeString(root.resolve("broken.py"), "def broken(:\n    pass\n");
        Path valid =
                Files.copy(
                        Path.of(PY_TEST_BASE_DIR, "generate_key.py"),
                        root.resolve("generate_key.py"));
        List<SourceModule> modules = List.of(new SourceModule(root, List.of(broken, valid)));

        // The valid file is still scanned in full.
        ScanResultDTO result = new PythonScannerService(root.toFile()).scan(modules);
        AssertableCBOM cbom = new AssertableCBOM(result.cbom());
        cbom.hasNumberOfDetections(5);
        assertThat(cbom.hasDetectionWithNameAt("Fernet", "generate_key.py", 4)).isTrue();
    }

    @Test
    void reportsPycaAesCbcKeySizesAtTheirCipherCalls() throws Exception {
        // Scan the three Cipher calls from the issue fixture.
        final File directory = new File("src/test/files/python/pyca-aes-key-size");
        final List<SourceModule> modules = new PythonIndexService(directory).index(null);
        final ScanResultDTO result = new PythonScannerService(directory).scan(modules);

        // Check that each key size has a distinct CBOM component at its Cipher call.
        assertThat(result.numberOfScannedFiles()).isEqualTo(1);
        assertThat(result.cbom().cycloneDXbom().getComponents())
                .extracting(
                        Component::getName,
                        component ->
                                component
                                        .getCryptoProperties()
                                        .getAlgorithmProperties()
                                        .getParameterSetIdentifier(),
                        component ->
                                component.getEvidence().getOccurrences().stream()
                                        .map(Occurrence::getLine)
                                        .toList())
                .containsExactlyInAnyOrder(
                        tuple("AES-128-CBC", "128", List.of(11)),
                        tuple("AES-192-CBC", "192", List.of(15)),
                        tuple("AES-256-CBC", "256", List.of(19)));
    }

    @Test
    void followsOnlyTheInlineAesConstructorPassedToEachCipher() throws Exception {
        // Scan several inline constructors in the same function.
        final File directory = new File("src/test/files/python/pyca-inline-aes");
        final List<SourceModule> modules = new PythonIndexService(directory).index(null);
        final ScanResultDTO result = new PythonScannerService(directory).scan(modules);

        // Verify that each constructor supplies a size only to the Cipher that received it.
        assertThat(result.cbom().cycloneDXbom().getComponents())
                .extracting(
                        Component::getName,
                        component ->
                                component.getEvidence().getOccurrences().stream()
                                        .map(Occurrence::getLine)
                                        .toList())
                .containsExactlyInAnyOrder(
                        tuple("AES-128-CBC", List.of(6)),
                        tuple("AES-192-CBC", List.of(8)),
                        tuple("AES-CBC", List.of(10)));
    }
}
