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
package org.pqca.scanning;

import static org.assertj.core.api.Assertions.assertThat;

import com.ibm.plugin.PythonAggregator;
import java.io.File;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.pqca.errors.ClientDisconnected;
import org.pqca.indexing.ProjectModule;
import org.pqca.indexing.python.PythonIndexService;
import org.pqca.scanning.python.PythonScannerService;
import org.pqca.utils.AssertableCBOM;

class PythonScannerServiceTest {

    private static final String PY_TEST_BASE_DIR = "src/test/files/python/pyca";

    @Test
    void scansFernetAndItsAlgorithms() throws ClientDisconnected {
        // Index the Python fixture containing a Fernet call.
        final File projectDirectory = new File(PY_TEST_BASE_DIR);
        final PythonIndexService pythonIndexService = new PythonIndexService(projectDirectory);
        final List<ProjectModule> projectModules = pythonIndexService.index(null);
        assertThat(projectModules).hasSize(1);
        final ProjectModule projectModule = projectModules.getFirst();
        assertThat(projectModule.inputFileList()).hasSize(1);

        // Run the standalone Python scanner against the indexed module.
        final PythonScannerService pythonScannerService =
                new PythonScannerService(projectDirectory);
        ScanResultDTO scanResult = pythonScannerService.scan(projectModules);

        // Verify the algorithms and key reported at the Fernet call site.
        assertThat(scanResult.numberOfScannedFiles()).isEqualTo(1);
        AssertableCBOM assertableCBOM = new AssertableCBOM(scanResult.cbom());
        assertableCBOM.hasNumberOfDetections(5);
        assertThat(PythonAggregator.getDetectedNodes()).isEmpty();

        assertThat(
                        assertableCBOM.hasDetectionWithNameAt(
                                "SHA-256", PY_TEST_BASE_DIR + "/generate_key.py", 4))
                .isTrue();

        assertThat(
                        assertableCBOM.hasDetectionWithNameAt(
                                "AES-128-CBC-PKCS7", PY_TEST_BASE_DIR + "/generate_key.py", 4))
                .isTrue();

        assertThat(
                        assertableCBOM.hasDetectionWithNameAt(
                                "HMAC-SHA-256", PY_TEST_BASE_DIR + "/generate_key.py", 4))
                .isTrue();

        assertThat(
                        assertableCBOM.hasDetectionWithNameAt(
                                "Fernet", PY_TEST_BASE_DIR + "/generate_key.py", 4))
                .isTrue();

        assertThat(
                        assertableCBOM.hasDetectionWithNameAt(
                                "secret-key", PY_TEST_BASE_DIR + "/generate_key.py", 4))
                .isTrue();
    }
}
