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
package com.ibm.output.cyclonedx;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.tuple;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.github.packageurl.PackageURL;
import com.ibm.mapper.model.ContextualEvidence;
import com.ibm.mapper.model.algorithms.AES;
import com.ibm.mapper.utils.DetectionLocation;
import com.ibm.output.cyclondx.CBOMOptions;
import com.ibm.output.cyclondx.CBOMOutputFile;
import com.ibm.output.cyclondx.CBOMOutputFileFactory;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import org.cyclonedx.model.Bom;
import org.cyclonedx.model.BomReference;
import org.cyclonedx.model.Component;
import org.cyclonedx.model.Composition;
import org.cyclonedx.model.LifecycleChoice;
import org.cyclonedx.model.Property;
import org.cyclonedx.parsers.JsonParser;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** The document metadata of a CBOM: its tool, lifecycle phase, subject and coverage. */
class CBOMMetadataTest {

    private final DetectionLocation location =
            new DetectionLocation("src/App.java", 1, 0, List.of(), "test");

    @TempDir Path tempDir;

    @Test
    void optionsDefaultToNoSubjectAndNoBehaviors() throws Exception {
        assertThat(CBOMOptions.DEFAULT.getProjectDirectory()).isEmpty();
        assertThat(CBOMOptions.DEFAULT.getSubject()).isEmpty();
        assertThat(CBOMOptions.DEFAULT.behaviorsEnabled()).isFalse();
        assertThat(new CBOMOutputFile().getOptions()).isEqualTo(CBOMOptions.DEFAULT);

        // A copy changes one option and keeps the others.
        PackageURL purl = new PackageURL("pkg:generic/checkout-api@1.4.0");
        CBOMOptions options =
                CBOMOptions.builder()
                        .projectDirectory(tempDir)
                        .subject(purl)
                        .behaviorsEnabled(true)
                        .build();
        CBOMOptions withoutBehaviors = options.toBuilder().behaviorsEnabled(false).build();
        assertThat(withoutBehaviors.projectDirectory()).isEqualTo(tempDir);
        assertThat(withoutBehaviors.subject()).isEqualTo(purl);
        assertThat(withoutBehaviors.behaviorsEnabled()).isFalse();
        assertThat(options.behaviorsEnabled()).isTrue();

        // The factory hands its options to every output file it creates.
        assertThat(new CBOMOutputFileFactory(options).createOutputFormat(List.of()).getOptions())
                .isEqualTo(options);
    }

    @Test
    void evidenceAndSubjectComeFromTheSameOptions() throws Exception {
        // One set of options makes evidence relative to the root and names the subject.
        DetectionLocation absolute =
                new DetectionLocation(
                        tempDir.resolve("src/App.java").toString(), 1, 0, List.of(), "test");
        Bom bom =
                new CBOMOutputFileFactory(
                                CBOMOptions.builder()
                                        .projectDirectory(tempDir)
                                        .subject(new PackageURL("pkg:generic/checkout-api@1.4.0"))
                                        .build())
                        .createOutputFormat(List.of(new AES(absolute)))
                        .getBom();

        assertThat(bom.getComponents().getFirst().getEvidence().getOccurrences())
                .extracting(org.cyclonedx.model.component.evidence.Occurrence::getLocation)
                .containsExactly("src/App.java");
        assertThat(bom.getMetadata().getComponent().getPurl())
                .isEqualTo("pkg:generic/checkout-api@1.4.0");
    }

    @Test
    void aSourceScanDefaultsToTheBuildPhaseEvenWithoutASubject() {
        CBOMOutputFile output = new CBOMOutputFile();
        output.add(List.of(new AES(location)));
        Bom bom = output.getBom();

        // A scan reports what the code implements, whether or not its subject is known.
        assertThat(bom.getMetadata().getLifecycles().getLifecycleChoice())
                .extracting(LifecycleChoice::getPhase)
                .containsExactly(LifecycleChoice.Phase.BUILD);
        assertThat(output.getOptions().getSubject()).isEmpty();
        assertThat(bom.getMetadata().getComponent()).isNull();
        assertThat(bom.getCompositions()).isNull();
    }

    @Test
    void anImageScanWritesOnlyItsOwnPhaseAndTool() throws Exception {
        CBOMOptions options =
                CBOMOptions.builder()
                        .phase(LifecycleChoice.Phase.POST_BUILD)
                        .tool(new CBOMOptions.Tool("Image Scanner", "Example", "1.2.3"))
                        .build();
        CBOMOutputFile output = new CBOMOutputFileFactory(options).createOutputFormat(List.of());
        Path file = tempDir.resolve("image.cdx.json");
        output.saveTo(file.toFile());

        ObjectMapper mapper = new ObjectMapper();
        JsonNode metadata = mapper.readTree(file.toFile()).path("metadata");
        assertThat(metadata.path("lifecycles"))
                .isEqualTo(mapper.readTree("[{\"phase\":\"post-build\"}]"));
        assertThat(metadata.path("tools"))
                .isEqualTo(
                        mapper.readTree(
                                """
                                {"services": [{
                                  "provider": {"name": "Example"},
                                  "name": "Image Scanner",
                                  "version": "1.2.3"
                                }]}
                                """));
    }

    @Test
    void namesTheSubjectAfterItsPackageUrl() throws Exception {
        PackageURL purl = new PackageURL("pkg:maven/com.example/checkout-api@1.4.0");
        CBOMOutputFile output =
                new CBOMOutputFileFactory(subject(purl)).createOutputFormat(List.of());
        output.add(List.of(new AES(location)));
        Bom bom = output.getBom();

        // The subject is the product the package URL names, typed for the PKIC profiles.
        assertThat(output.getOptions().getSubject()).contains(purl);
        Component subject = bom.getMetadata().getComponent();
        assertThat(subject.getType()).isEqualTo(Component.Type.APPLICATION);
        assertThat(subject.getBomRef()).isEqualTo("scanned-application");
        assertThat(subject.getGroup()).isEqualTo("com.example");
        assertThat(subject.getName()).isEqualTo("checkout-api");
        assertThat(subject.getVersion()).isEqualTo("1.4.0");
        assertThat(subject.getPurl()).isEqualTo("pkg:maven/com.example/checkout-api@1.4.0");
        assertThat(subject.getProperties())
                .extracting(Property::getName, Property::getValue)
                .containsExactly(tuple("pkic:profile:subjectType", "product"));

        // A static scan never claims to have found every use of cryptography.
        assertThat(bom.getCompositions())
                .singleElement()
                .satisfies(composition -> {
                    assertThat(composition.getAggregate())
                            .isEqualTo(Composition.Aggregate.INCOMPLETE);
                    assertThat(composition.getAssemblies())
                            .containsExactly(new BomReference(subject.getBomRef()));
                });

        // The inventory itself is unchanged by naming the subject.
        assertThat(bom.getComponents()).extracting(Component::getName).containsExactly("AES");
    }

    @Test
    void aGenericSubjectHasNoGroupAndAnUnversionedOneNoVersion() throws Exception {
        Bom bom =
                new CBOMOutputFileFactory(
                                subject(new PackageURL("pkg:generic/com.example%3Acheckout%20api")))
                        .createOutputFormat(List.of())
                        .getBom();

        Component subject = bom.getMetadata().getComponent();
        assertThat(subject.getGroup()).isNull();
        assertThat(subject.getName()).isEqualTo("com.example:checkout api");
        assertThat(subject.getVersion()).isNull();
        assertThat(subject.getPurl()).isEqualTo("pkg:generic/com.example%3Acheckout%20api");
    }

    @Test
    void eachBomStatesTheSubjectOnce() throws Exception {
        CBOMOutputFile output =
                new CBOMOutputFileFactory(subject(new PackageURL("pkg:generic/checkout-api@1.4.0")))
                        .createOutputFormat(List.of());

        // Repeated serialization builds a fresh document, not one that accumulates metadata.
        output.getBom();
        Bom bom = output.getBom();
        assertThat(bom.getMetadata().getComponent().getProperties()).hasSize(1);
        assertThat(bom.getCompositions()).hasSize(1);
    }

    @Test
    void behaviorsReferToTheNamedSubject() throws Exception {
        CBOMOutputFile output =
                new CBOMOutputFileFactory(
                                CBOMOptions.builder()
                                        .subject(new PackageURL("pkg:generic/checkout-api@1.4.0"))
                                        .behaviorsEnabled(true)
                                        .build())
                        .createOutputFormat(
                                List.of(
                                        new AES(location),
                                        new ContextualEvidence("JWT", location)));
        Bom bom = output.getBom();

        // The behaviors' actor is the subject, named by a reference that outlives its version.
        Component subject = bom.getMetadata().getComponent();
        assertThat(subject.getName()).isEqualTo("checkout-api");
        assertThat(subject.getProperties())
                .extracting(Property::getName)
                .containsExactly("pkic:profile:subjectType", CBOMOutputFile.BEHAVIOR_PROPERTY_NAME);
        JsonNode behaviors =
                new ObjectMapper()
                        .readTree(subject.getProperties().get(1).getValue())
                        .path("instances");
        assertThat(behaviors).isNotEmpty();
        assertThat(behaviors)
                .allSatisfy(instance ->
                        assertThat(instance.at("/actors/0").asText())
                                .isEqualTo(subject.getBomRef()));
    }

    @Test
    void savesAsValidCycloneDx16() throws Exception {
        CBOMOutputFile output =
                new CBOMOutputFileFactory(subject(new PackageURL("pkg:generic/checkout-api@1.4.0")))
                        .createOutputFormat(List.of());
        output.add(List.of(new AES(location)));
        Path file = tempDir.resolve("cbom.json");
        output.saveTo(file.toFile());

        // The document is written in the subclass's schema version.
        String serialized = Files.readString(file);
        assertThat(new JsonParser().validate(serialized, org.cyclonedx.Version.VERSION_16))
                .isEmpty();
        JsonNode document = new ObjectMapper().readTree(serialized);
        assertThat(document.path("specVersion").asText()).isEqualTo("1.6");
        assertThat(document.at("/metadata/lifecycles/0/phase").asText()).isEqualTo("build");
        assertThat(document.at("/metadata/component/purl").asText())
                .isEqualTo("pkg:generic/checkout-api@1.4.0");
        assertThat(document.at("/compositions/0/aggregate").asText()).isEqualTo("incomplete");
        assertThat(document.at("/compositions/0/assemblies/0").asText())
                .isEqualTo(document.at("/metadata/component/bom-ref").asText());
    }

    private static CBOMOptions subject(PackageURL purl) {
        return CBOMOptions.builder().subject(purl).build();
    }
}
