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
package org.pqca.scanning.java;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalStateException;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.tuple;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.ibm.engine.rule.version.LibrarySelections;
import com.ibm.output.cyclondx.CBOMOutputFile;
import com.ibm.plugin.JavaAggregator;
import java.io.File;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.cyclonedx.model.Component;
import org.cyclonedx.model.Property;
import org.cyclonedx.model.Service;
import org.junit.jupiter.api.Test;
import org.pqca.errors.ClientDisconnected;
import org.pqca.indexing.ProjectModule;
import org.pqca.indexing.java.JavaIndexService;
import org.pqca.progress.ProgressMessage;
import org.pqca.progress.ProgressMessageType;
import org.pqca.scanning.CBOM;
import org.pqca.scanning.ScanResultDTO;
import org.pqca.utils.AssertableCBOM;

class JavaScannerServiceTest {

    @Test
    void usesTheScannerRootEvenWhenTheIndexIncludesFilesOutsideIt() throws Exception {
        Path checkout = Path.of("src/test/files/checkout").toAbsolutePath();
        var modules = new JavaIndexService(checkout.toFile()).index(null);
        List<ProgressMessage> progress = new ArrayList<>();
        var scanner = new JavaScannerService(progress::add, checkout.resolve("first").toFile());
        scanner.setRequireBuild(false);

        CBOMOutputFile collected = new CBOMOutputFile();
        scanner.scan(modules, collected::add);
        CBOM standalone = scanner.scan(modules).cbom();

        String outside =
                checkout.resolve("second/src/Hash.java")
                        .toString()
                        .replace(File.separatorChar, '/');
        for (CBOM cbom : List.of(new CBOM(collected.getBom()), standalone)) {
            var report = new AssertableCBOM(cbom);
            assertThat(report.hasDetectionWithNameAt("SHA-256", "src/Hash.java", 5)).isTrue();
            assertThat(report.hasDetectionWithNameAt("SHA-384", outside, 5)).isTrue();
        }

        // Progress reports the same two locations, once each across the two scans.
        ObjectMapper mapper = new ObjectMapper();
        List<String> locations = new ArrayList<>();
        for (ProgressMessage event : progress) {
            if (event.type() == ProgressMessageType.DETECTION) {
                locations.addAll(mapper.readTree(event.message()).findValuesAsText("location"));
            }
        }
        assertThat(locations).containsExactlyInAnyOrder("src/Hash.java", outside);
    }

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
        assertThat(assertableCBOM.hasDetectionWithNameAt("SHA-256", "JavaCrypto.java", 6)).isTrue();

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

    @Test
    void skipsRulesForOtherReleasesOfTheGivenLibraries() throws Exception {
        final File projectDirectory = new File("src/test/files/java/bouncycastle");
        final List<ProjectModule> projectModules =
                new JavaIndexService(projectDirectory).index(null);

        // a stub of the class in the fixture's sources stands in for the Bouncy Castle jar
        final JavaScannerService everyRule = new JavaScannerService(projectDirectory);
        everyRule.setRequireBuild(false);
        final ScanResultDTO everyRuleResult = everyRule.scan(projectModules);
        new AssertableCBOM(everyRuleResult.cbom()).hasNumberOfDetections(1);
        final Component mlDsa =
                everyRuleResult.cbom().cycloneDXbom().getComponents().stream()
                        .filter(component -> component.getName().startsWith("ML-DSA"))
                        .findFirst()
                        .orElseThrow();
        assertThat(mlDsa.getProperties())
                .extracting(Property::getName, Property::getValue)
                .containsExactly(tuple("cbomkit:library", "bcprov@[1.84,)"));

        final JavaScannerService bc186 = new JavaScannerService(projectDirectory);
        bc186.setRequireBuild(false);
        bc186.setLibraries("bcprov@1.86");
        new AssertableCBOM(bc186.scan(projectModules).cbom()).hasNumberOfDetections(1);

        // bcprov 1.81 predates the rule set, so the class is not detected
        final JavaScannerService bc181 = new JavaScannerService(projectDirectory);
        bc181.setRequireBuild(false);
        bc181.setLibraries("bcprov@1.81");
        assertThat(bc181.scan(projectModules).cbom().cycloneDXbom().getComponents()).isEmpty();

        assertThat(
                        LibrarySelections.current(JavaAggregator.getLanguageSupport().getClass())
                                .isAll())
                .isTrue();
    }

    @Test
    void rejectsAnUnknownLibrary() {
        final JavaScannerService service = new JavaScannerService(new File("."));
        assertThatThrownBy(() -> service.setLibraries("bcprv@1.81"))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("bcprv");
    }
}
