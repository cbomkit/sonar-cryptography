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
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.tuple;

import com.github.packageurl.PackageURL;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.algorithms.RSA;
import com.ibm.mapper.utils.DetectionLocation;
import com.ibm.output.cyclondx.CBOMOptions;
import java.io.File;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.function.Consumer;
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

    private static ScannerService scanner(IProgressDispatcher progress, File directory) {
        var files = new LanguageFiles("test", name -> name.endsWith(".test")) {};
        return new ScannerService(progress, directory, files) {
            @Override
            protected ScanResultDTO analyze(ScanInputs inputs, Consumer<List<INode>> findings) {
                return new ScanResultDTO(0, 0, 0, 0, null);
            }
        };
    }
}
