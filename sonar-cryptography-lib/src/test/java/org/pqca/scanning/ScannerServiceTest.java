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
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.tuple;

import com.github.packageurl.PackageURL;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.algorithms.RSA;
import com.ibm.mapper.utils.DetectionLocation;
import com.ibm.output.cyclondx.CBOMOptions;
import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import org.cyclonedx.model.Bom;
import org.cyclonedx.model.Component;
import org.cyclonedx.model.Component.Type;
import org.cyclonedx.model.Evidence;
import org.cyclonedx.model.LifecycleChoice;
import org.cyclonedx.model.Metadata;
import org.cyclonedx.model.Service;
import org.cyclonedx.model.component.crypto.AlgorithmProperties;
import org.cyclonedx.model.component.crypto.CryptoProperties;
import org.cyclonedx.model.component.crypto.enums.AssetType;
import org.cyclonedx.model.component.crypto.enums.Primitive;
import org.cyclonedx.model.component.evidence.Occurrence;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.pqca.errors.ClientDisconnected;
import org.pqca.progress.IProgressDispatcher;
import org.pqca.progress.ProgressMessage;

public class ScannerServiceTest {
    @Test
    void mergesAbsoluteAndRelativeLocationsBeforeReporting(@TempDir Path project) {
        List<ProgressMessage> progress = new ArrayList<>();
        ScannerService scanner = scanner(progress::add, project.toFile());
        String absolute = project.resolve("src/Keys.java").toString();
        scanner.accept(List.of(new RSA(new DetectionLocation(absolute, 1, 0, List.of(), null))));
        scanner.accept(List.of(new RSA(new DetectionLocation("src/Keys.java", 1, 0))));

        // Both spellings must count as one occurrence even before the first read of the report.
        var component = scanner.getBOM().orElseThrow().getComponents().getFirst();
        assertThat(component.getEvidence().getOccurrences())
                .extracting(Occurrence::getLocation)
                .containsExactly("src/Keys.java");

        assertThat(progress)
                .extracting(ProgressMessage::message)
                .singleElement()
                .asString()
                .contains("\"location\":\"src/Keys.java\"");
    }

    @Test
    void testDeduplication() {
        // Create a component with two identical findings
        Component c = new Component();
        c.setName("test");
        c.setBomRef("test-ref");
        c.setType(Type.CRYPTOGRAPHIC_ASSET);

        CryptoProperties cp = new CryptoProperties();
        cp.setAssetType(AssetType.ALGORITHM);
        AlgorithmProperties ap = new AlgorithmProperties();
        ap.setPrimitive(Primitive.UNKNOWN);
        cp.setAlgorithmProperties(ap);
        c.setCryptoProperties(cp);

        Evidence e = new Evidence();
        Occurrence o1 = new Occurrence();
        o1.setLocation("/tmp/x");
        o1.setLine(1);
        o1.setOffset(0);
        e.setOccurrences(List.of(o1, o1));
        c.setEvidence(e);

        // Exercise the shared scanner state in every language selection.
        ScannerService scannerService = scanner(null, new File("."));
        Optional<Component> deduplicated = scannerService.deduplicateFindings(c);
        // Deduplicating this component should produce a component with only one
        // finding.
        assertThat(deduplicated)
                .hasValueSatisfying(dc -> {
                    assertThat(dc.getName()).isEqualTo(c.getName());
                    assertThat(dc.getBomRef()).isEqualTo(c.getBomRef());
                    assertThat(dc.getType()).isEqualTo(c.getType());
                    assertThat(dc.getCryptoProperties()).isEqualTo(cp); // same instance
                    assertThat(dc.getEvidence().getOccurrences()).hasSize(1);
                });

        // The ScannerService keeps state. Deduplicating tne same component again
        // would create an invilid component with no findings. The method should
        // return Optional.empty().
        deduplicated = scannerService.deduplicateFindings(c);
        assertThat(deduplicated).isEmpty();
    }

    @Test
    void scanReturnsTheConfiguredPhaseAndTool(@TempDir Path project) throws Exception {
        ScannerService scanner = scanner(null, project.toFile());
        scanner.setOptions(
                CBOMOptions.builder()
                        .phase(LifecycleChoice.Phase.OPERATIONS)
                        .tool(new CBOMOptions.Tool("Config Scanner", "Example", "1.2.3"))
                        .build());

        CBOM cbom = scanner.scan(List.of()).cbom();
        Metadata metadata = cbom.cycloneDXbom().getMetadata();
        assertThat(metadata.getLifecycles().getLifecycleChoice())
                .extracting(LifecycleChoice::getPhase)
                .containsExactly(LifecycleChoice.Phase.OPERATIONS);
        assertThat(metadata.getToolChoice().getServices())
                .extracting(
                        Service::getName,
                        service -> service.getProvider().getName(),
                        Service::getVersion)
                .containsExactly(tuple("Config Scanner", "Example", "1.2.3"));

        cbom.addMetadata(null, null, null, null);
        assertThat(metadata.getToolChoice().getServices())
                .extracting(Service::getName)
                .containsExactly("Config Scanner", "CBOMkit");
    }

    @Test
    void optionsNameTheSubjectAndKeepEvidenceRelativeToTheScanner(@TempDir Path project)
            throws Exception {
        List<ProgressMessage> progress = new ArrayList<>();
        ScannerService scanner = scanner(progress::add, project.toFile());

        // The options name the subject; their root is ignored in favor of the scanner's.
        scanner.setOptions(
                CBOMOptions.builder()
                        .projectDirectory(project.resolve("elsewhere"))
                        .subject(new PackageURL("pkg:maven/com.example/checkout@1.4.0"))
                        .build());
        String absolute = project.resolve("src/Keys.java").toString();
        scanner.accept(List.of(new RSA(new DetectionLocation(absolute, 1, 0, List.of(), null))));

        // The CBOM and the progress events report the same project-relative location.
        Bom bom = scanner.getBOM().orElseThrow();
        assertThat(bom.getMetadata().getComponent().getPurl())
                .isEqualTo("pkg:maven/com.example/checkout@1.4.0");
        assertThat(bom.getComponents().getFirst().getEvidence().getOccurrences())
                .extracting(Occurrence::getLocation)
                .containsExactly("src/Keys.java");
        assertThat(progress)
                .extracting(ProgressMessage::message)
                .singleElement()
                .asString()
                .contains("\"location\":\"src/Keys.java\"");

        // Replacing the options would drop the findings collected so far.
        assertThatThrownBy(() -> scanner.setOptions(CBOMOptions.DEFAULT))
                .isInstanceOf(IllegalStateException.class);
    }

    @Test
    void stopsAtTheNextModuleAndRethrowsTheCollectorFailureAfterCleanup(@TempDir Path root)
            throws Exception {
        // Each module delivers two findings, so a single delivery shows the scan stopped early.
        List<String> analyzed = new ArrayList<>();
        boolean[] cleanedUp = {false};
        ScannerService scanner = analyzer(root, analyzed, cleanedUp, null);
        var failure = new IllegalStateException("collector closed");
        List<List<INode>> delivered = new ArrayList<>();

        // The first failure is the caller's own exception, not a wrapper.
        assertThatThrownBy(() ->
                        scanner.scan(
                                twoModules(root),
                                nodes -> {
                                    delivered.add(nodes);
                                    throw failure;
                                }))
                .isSameAs(failure)
                .hasNoSuppressedExceptions();
        assertThat(delivered).hasSize(1);
        assertThat(analyzed).containsExactly("first");
        assertThat(cleanedUp[0]).isTrue();
    }

    @Test
    void keepsALaterAnalyzerFailureWithTheCollectorFailure(@TempDir Path root) throws Exception {
        // The analyzer itself fails after the collector has, e.g. when progress disconnects.
        for (Throwable later :
                List.of(
                        new IllegalArgumentException("analyzer failed"),
                        new ClientDisconnected("progress closed"))) {
            ScannerService scanner = analyzer(root, new ArrayList<>(), new boolean[1], later);
            var failure = new IllegalStateException("collector closed");
            assertThatThrownBy(() ->
                            scanner.scan(
                                    twoModules(root),
                                    nodes -> {
                                        throw failure;
                                    }))
                    .isSameAs(failure)
                    .hasSuppressedException(later);

            // Without a collector failure, the analyzer's own exception reaches the caller as is.
            assertThatThrownBy(() -> scanner.scan(twoModules(root), nodes -> {})).isSameAs(later);
        }
    }

    @Test
    void keepsTheCollectorFailureWhenTheAnalyzerRunsOutOfMemory(@TempDir Path root)
            throws Exception {
        var error = new OutOfMemoryError("analyzer");
        ScannerService scanner = analyzer(root, new ArrayList<>(), new boolean[1], error);
        var failure = new IllegalStateException("collector closed");
        assertThatThrownBy(() ->
                        scanner.scan(
                                twoModules(root),
                                nodes -> {
                                    throw failure;
                                }))
                .isSameAs(error)
                .hasSuppressedException(failure);
    }

    @Test
    void rejectsAModuleListedTwice(@TempDir Path root) throws Exception {
        // Two entries for one directory would give the analyzer two contexts for one package.
        Path a = Files.createFile(root.resolve("a.test"));
        Path b = Files.createFile(root.resolve("b.test"));
        List<String> analyzed = new ArrayList<>();
        ScannerService scanner = analyzer(root, analyzed, new boolean[1], null);
        assertThatIllegalArgumentException()
                .isThrownBy(() ->
                        scanner.scan(
                                List.of(
                                        new SourceModule(root, List.of(a)),
                                        new SourceModule(root.resolve("."), List.of(b))),
                                nodes -> {}))
                .withMessageContaining("Duplicate module");
        assertThat(analyzed).isEmpty();
    }

    @Test
    void handsAnalyzersReadOnlyInputs(@TempDir Path root) throws Exception {
        // Subclasses receive the prepared selection but cannot change it.
        Path file = Files.createFile(root.resolve("a.test"));
        List<ScannerService.ScanInputs> received = new ArrayList<>();
        var files = new LanguageFiles("test", name -> name.endsWith(".test")) {};
        new ScannerService(null, root.toFile(), files) {
            @Override
            protected ScanResultDTO analyze(ScanInputs inputs, Findings findings) {
                received.add(inputs);
                return new ScanResultDTO(0, 0, 0, 0, null);
            }
        }.scan(List.of(new SourceModule(root, List.of(file))), nodes -> {});

        ScannerService.ScanInputs inputs = received.getFirst();
        assertThatThrownBy(() -> inputs.modules().clear())
                .isInstanceOf(UnsupportedOperationException.class);
        assertThatThrownBy(() -> inputs.archives().clear())
                .isInstanceOf(UnsupportedOperationException.class);
        assertThatThrownBy(() -> inputs.modules().getFirst().files().clear())
                .isInstanceOf(UnsupportedOperationException.class);
    }

    private static List<SourceModule> twoModules(Path root) throws IOException {
        List<SourceModule> modules = new ArrayList<>();
        for (String name : List.of("first", "second")) {
            Path directory = Files.createDirectories(root.resolve(name));
            Path file = directory.resolve("a.test");
            if (!Files.exists(file)) {
                Files.createFile(file);
            }
            modules.add(new SourceModule(directory, List.of(file)));
        }
        return modules;
    }

    /** Delivers two findings per module and records each module it starts. */
    private static ScannerService analyzer(
            Path root, List<String> analyzed, boolean[] cleanedUp, Throwable failAtEnd) {
        var files = new LanguageFiles("test", name -> name.endsWith(".test")) {};
        return new ScannerService(null, root.toFile(), files) {
            @Override
            protected ScanResultDTO analyze(ScanInputs inputs, Findings findings)
                    throws ClientDisconnected {
                try {
                    for (ModuleInputs module : inputs.modules()) {
                        if (findings.collectorFailed()) {
                            break;
                        }
                        analyzed.add(module.identifier());
                        findings.accept(List.of(new RSA(new DetectionLocation("a", 1, 0))));
                        findings.accept(List.of(new RSA(new DetectionLocation("b", 1, 0))));
                    }
                    if (failAtEnd instanceof ClientDisconnected disconnected) {
                        throw disconnected;
                    }
                    if (failAtEnd instanceof RuntimeException runtime) {
                        throw runtime;
                    }
                    if (failAtEnd instanceof Error error) {
                        throw error;
                    }
                    return new ScanResultDTO(0, 0, 0, 0, null);
                } finally {
                    cleanedUp[0] = true;
                }
            }
        };
    }

    private static ScannerService scanner(IProgressDispatcher progress, File directory) {
        var files = new LanguageFiles("test", name -> name.endsWith(".test")) {};
        return new ScannerService(progress, directory, files) {
            @Override
            protected ScanResultDTO analyze(ScanInputs inputs, Findings findings) {
                return new ScanResultDTO(0, 0, 0, 0, null);
            }
        };
    }
}
