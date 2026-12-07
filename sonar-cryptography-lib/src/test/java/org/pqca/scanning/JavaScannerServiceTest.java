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
import static org.assertj.core.api.Assertions.assertThatIllegalStateException;

import com.ibm.plugin.JavaAggregator;
import java.io.File;
import java.util.ArrayList;
import java.util.List;
import org.cyclonedx.model.Service;
import org.junit.jupiter.api.Test;
import org.pqca.errors.ClientDisconnected;
import org.pqca.indexing.ProjectModule;
import org.pqca.indexing.java.JavaIndexService;
import org.pqca.scanning.java.JavaScannerService;
import org.pqca.utils.AssertableCBOM;

class JavaScannerServiceTest {

    @Test
    void testRequireBuildException() throws ClientDisconnected {
        final File projectDirectory = new File("src/test/files/java/plain");
        final JavaIndexService javaIndexService = new JavaIndexService(projectDirectory);

        final List<ProjectModule> projectModules = javaIndexService.index(null);
        final JavaScannerService javaScannerService = new JavaScannerService(projectDirectory);
        javaScannerService.setRequireBuild(true);

        assertThatIllegalStateException()
                .isThrownBy(() -> javaScannerService.scan(projectModules))
                .withMessage(
                        "No Java build artifacts found. Project must be built prior to scanning");
    }

    @Test
    void testRequireBuildTrue() throws ClientDisconnected {
        final File projectDirectory = new File("src/test/files/java/plain");
        final JavaIndexService javaIndexService = new JavaIndexService(projectDirectory);

        final List<ProjectModule> projectModules = javaIndexService.index(null);
        final JavaScannerService javaScannerService = new JavaScannerService(projectDirectory);
        javaScannerService.setRequireBuild(true);
        javaScannerService.addJavaDependencyJar(projectDirectory.getAbsolutePath());
        javaScannerService.scan(projectModules);

        ScanResultDTO scanResult = javaScannerService.scan(projectModules);
        AssertableCBOM assertableCBOM = new AssertableCBOM(scanResult.cbom());
        assertableCBOM.hasNumberOfDetections(1);
    }

    @Test
    void scansJavaWithoutBuildArtifactsWhenAllowed() throws ClientDisconnected {
        final File projectDirectory = new File("src/test/files/java/plain");
        final JavaIndexService javaIndexService = new JavaIndexService(projectDirectory);

        // Index a source with a single SHA-256 call and scan it without a classpath.
        final List<ProjectModule> projectModules = javaIndexService.index(null);
        final JavaScannerService javaScannerService = new JavaScannerService(projectDirectory);
        javaScannerService.setRequireBuild(false);

        ScanResultDTO scanResult = javaScannerService.scan(projectModules);

        // Verify the finding and the scan statistics reported to the caller.
        assertThat(scanResult.numberOfScannedFiles()).isEqualTo(1);
        AssertableCBOM assertableCBOM = new AssertableCBOM(scanResult.cbom());
        assertableCBOM.hasNumberOfDetections(1);
        assertThat(JavaAggregator.getDetectedNodes()).isEmpty();
        assertThat(
                        assertableCBOM.hasDetectionWithNameAt(
                                "SHA-256", "src/test/files/java/plain/JavaCrypto.java", 6))
                .isTrue();

        // Standalone output includes the build version from the library's metadata.
        assertThat(scanResult.cbom().cycloneDXbom().getMetadata().getToolChoice().getServices())
                .singleElement()
                .extracting(Service::getVersion)
                .isNotNull()
                .isNotEqualTo("0.0.0");
    }

    @Test
    void testNoJavaProjects() throws ClientDisconnected {
        final File projectDirectory = new File("src/test/files/java/plain");
        final List<ProjectModule> projectModules = new ArrayList<ProjectModule>();
        final JavaScannerService javaScannerService = new JavaScannerService(projectDirectory);
        javaScannerService.setRequireBuild(true);

        ScanResultDTO scanResult = javaScannerService.scan(projectModules);
        AssertableCBOM assertableCBOM = new AssertableCBOM(scanResult.cbom());
        assertableCBOM.hasNumberOfDetections(0);
    }
}
