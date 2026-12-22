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
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.jar.JarOutputStream;
import org.cyclonedx.model.Component;
import org.cyclonedx.model.Property;
import org.cyclonedx.model.Service;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.pqca.errors.ClientDisconnected;
import org.pqca.indexing.java.JavaIndexService;
import org.pqca.progress.ProgressMessage;
import org.pqca.progress.ProgressMessageType;
import org.pqca.scanning.CBOM;
import org.pqca.scanning.ScanResultDTO;
import org.pqca.scanning.SourceModule;
import org.pqca.utils.AssertableCBOM;

class JavaScannerServiceTest {

    @Test
    void usesTheScannerRootForBothReportsAndProgress() throws Exception {
        Path checkout = Path.of("src/test/files/checkout").toAbsolutePath();
        var modules = new JavaIndexService(checkout.toFile()).index(null);
        List<ProgressMessage> progress = new ArrayList<>();
        var scanner = new JavaScannerService(progress::add, checkout.toFile());

        // Both overloads prepare the same checkout-relative inputs.
        CBOMOutputFile collected = new CBOMOutputFile();
        scanner.scan(modules, collected::add);
        CBOM standalone = scanner.scan(modules).cbom();

        for (CBOM cbom : List.of(new CBOM(collected.getBom()), standalone)) {
            var report = new AssertableCBOM(cbom);
            assertThat(report.hasDetectionWithNameAt("SHA-256", "first/src/Hash.java", 5)).isTrue();
            assertThat(report.hasDetectionWithNameAt("SHA-384", "second/src/Hash.java", 5))
                    .isTrue();
        }

        // Progress reports the same two locations, once each across the two scans.
        ObjectMapper mapper = new ObjectMapper();
        List<String> locations = new ArrayList<>();
        for (ProgressMessage event : progress) {
            if (event.type() == ProgressMessageType.DETECTION) {
                locations.addAll(mapper.readTree(event.message()).findValuesAsText("location"));
            }
        }
        assertThat(locations)
                .containsExactlyInAnyOrder("first/src/Hash.java", "second/src/Hash.java");
    }

    @Test
    void rejectsOutsideModulesBeforePublishingFindings() throws Exception {
        // Only the first module belongs to this scanner's checkout.
        Path checkout = Path.of("src/test/files/checkout").toAbsolutePath();
        var modules = new JavaIndexService(checkout.toFile()).index(null);
        var scanner = new JavaScannerService(checkout.resolve("first").toFile());
        var output = new CBOMOutputFile();

        // Validate the full selection before either overload starts the analyzer.
        assertThatThrownBy(() -> scanner.scan(modules, output::add))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("second");
        assertThat(output.getBom().getComponents()).isEmpty();
        assertThatThrownBy(() -> scanner.scan(modules))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("second");
    }

    @Test
    void readsAllSelectedSourcesBeforeAnalyzingTheFirstModule() throws Exception {
        // The first module has a finding, but the second file is no longer available.
        Path root = Path.of("src/test/files/checkout").toAbsolutePath();
        Path missing = root.resolve("second/src/Missing.java");
        var modules =
                List.of(
                        new SourceModule(
                                root.resolve("first"),
                                List.of(root.resolve("first/src/Hash.java"))),
                        new SourceModule(root.resolve("second"), List.of(missing)));
        var scanner = new JavaScannerService(root.toFile());
        var collected = new CBOMOutputFile();

        // Neither the shared collector nor the scanner's own CBOM should receive partial results.
        assertThatThrownBy(() -> scanner.scan(modules, collected::add))
                .isInstanceOf(IOException.class)
                .hasMessageContaining(missing.toString());
        assertThat(collected.getBom().getComponents()).isEmpty();
        assertThatThrownBy(() -> scanner.scan(modules)).isInstanceOf(IOException.class);
        assertThat(scanner.scan(List.of()).cbom().cycloneDXbom().getComponents()).isEmpty();
    }

    @Test
    void stopsBeforeTheNextModuleWhenTheCollectorFails() throws Exception {
        // The checkout has two Java modules, each with one finding.
        Path root = Path.of("src/test/files/checkout").toAbsolutePath();
        var modules = new JavaIndexService(root.toFile()).index(null);
        assertThat(modules).hasSize(2);
        List<ProgressMessage> progress = new ArrayList<>();
        var scanner = new JavaScannerService(progress::add, root.toFile());

        // The second module never starts, and the analyzer has released its state.
        var failure = new IllegalStateException("collector closed");
        assertThatThrownBy(() ->
                        scanner.scan(
                                modules,
                                nodes -> {
                                    throw failure;
                                }))
                .isSameAs(failure);
        assertThat(progress)
                .extracting(ProgressMessage::message)
                .anyMatch(message -> message.contains("first"))
                .noneMatch(message -> message.contains("second"));
        assertThat(JavaAggregator.getDetectedNodes()).isEmpty();
    }

    @Test
    void testRequireBuildException() throws ClientDisconnected {
        final File projectDirectory = new File("src/test/files/java/plain");
        final JavaIndexService javaIndexService = new JavaIndexService(projectDirectory);

        final List<SourceModule> projectModules = javaIndexService.index(null);
        final JavaScannerService javaScannerService = new JavaScannerService(projectDirectory);
        javaScannerService.setRequireBuild(true);

        assertThatIllegalStateException()
                .isThrownBy(() -> javaScannerService.scan(projectModules))
                .withMessage(
                        "No Java build artifacts found. Project must be built prior to scanning");
    }

    @Test
    void testRequireBuildTrue() throws Exception {
        final File projectDirectory = new File("src/test/files/java/plain");
        final JavaIndexService javaIndexService = new JavaIndexService(projectDirectory);

        final List<SourceModule> projectModules = javaIndexService.index(null);
        final JavaScannerService javaScannerService = new JavaScannerService(projectDirectory);
        javaScannerService.setRequireBuild(true);
        javaScannerService.addJavaDependencyJar(projectDirectory.getAbsolutePath());
        javaScannerService.scan(projectModules);

        ScanResultDTO scanResult = javaScannerService.scan(projectModules);
        AssertableCBOM assertableCBOM = new AssertableCBOM(scanResult.cbom());
        assertableCBOM.hasNumberOfDetections(1);
    }

    @Test
    void aSelectedArchiveSatisfiesRequireBuild(@TempDir Path root) throws Exception {
        // An archive that is the only artifact counts, one SonarJava cannot use does not.
        Path source =
                Files.copy(
                        Path.of("src/test/files/java/plain/JavaCrypto.java"),
                        root.resolve("JavaCrypto.java"));
        Path lib = Files.createDirectory(root.resolve("lib"));
        Path archive = lib.resolve("deps.jar");
        Path android = lib.resolve("android.jar");
        for (Path jar : List.of(archive, android)) {
            new JarOutputStream(Files.newOutputStream(jar)).close();
        }
        var scanner = new JavaScannerService(root.toFile());
        scanner.setRequireBuild(true);

        // A source without artifacts fails, with a usable archive it scans.
        var sources = new SourceModule(root, List.of(source));
        assertThatIllegalStateException().isThrownBy(() -> scanner.scan(List.of(sources)));
        assertThatIllegalStateException()
                .isThrownBy(() ->
                        scanner.scan(List.of(sources, new SourceModule(lib, List.of(android)))));
        var result = scanner.scan(List.of(sources, new SourceModule(lib, List.of(archive))));
        assertThat(result.numberOfScannedFiles()).isOne();
        new AssertableCBOM(result.cbom()).hasNumberOfDetections(1);
    }

    @Test
    void scansJavaWithoutBuildArtifactsByDefault() throws Exception {
        final File projectDirectory = new File("src/test/files/java/plain");
        final JavaIndexService javaIndexService = new JavaIndexService(projectDirectory);

        // Index a source with a single SHA-256 call and scan it without a classpath.
        final List<SourceModule> projectModules = javaIndexService.index(null);
        final JavaScannerService javaScannerService = new JavaScannerService(projectDirectory);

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
    void testNoJavaProjects() throws Exception {
        final File projectDirectory = new File("src/test/files/java/plain");
        final JavaScannerService javaScannerService = new JavaScannerService(projectDirectory);
        javaScannerService.setRequireBuild(true);

        ScanResultDTO scanResult = javaScannerService.scan(List.of());
        AssertableCBOM assertableCBOM = new AssertableCBOM(scanResult.cbom());
        assertableCBOM.hasNumberOfDetections(0);
    }

    @Test
    void skipsRulesForOtherReleasesOfTheGivenLibraries() throws Exception {
        final File projectDirectory = new File("src/test/files/java/bouncycastle");
        final List<SourceModule> projectModules =
                new JavaIndexService(projectDirectory).index(null);

        // a stub of the class in the fixture's sources stands in for the Bouncy Castle jar
        final JavaScannerService everyRule = new JavaScannerService(projectDirectory);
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
        bc186.setLibraries("bcprov@1.86");
        new AssertableCBOM(bc186.scan(projectModules).cbom()).hasNumberOfDetections(1);

        // bcprov 1.81 predates the rule set, so the class is not detected
        final JavaScannerService bc181 = new JavaScannerService(projectDirectory);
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
