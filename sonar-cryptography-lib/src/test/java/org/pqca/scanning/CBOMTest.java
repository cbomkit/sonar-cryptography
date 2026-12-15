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
import static org.assertj.core.api.Assertions.tuple;

import com.github.packageurl.PackageURL;
import com.ibm.mapper.model.algorithms.AES;
import com.ibm.mapper.utils.DetectionLocation;
import com.ibm.output.cyclondx.CBOMOptions;
import com.ibm.output.cyclondx.CBOMOutputFile;
import com.ibm.output.cyclondx.CBOMOutputFileFactory;
import java.util.Date;
import java.util.List;
import org.cyclonedx.model.Bom;
import org.cyclonedx.model.Component;
import org.cyclonedx.model.Dependency;
import org.cyclonedx.model.LifecycleChoice;
import org.cyclonedx.model.Metadata;
import org.cyclonedx.model.Property;
import org.cyclonedx.model.Service;
import org.junit.jupiter.api.Test;

public class CBOMTest {
    @Test
    void testMergeAddMetadata() {
        Bom bom = new Bom();
        CBOM cbom = new CBOM(bom);
        cbom.addMetadata(
                "https://github.com/keycloak/keycloak",
                "main",
                "9c2825eb0e64aa7ea40b8dc3605d37046f6a24cb",
                "core");
        Metadata metadata = cbom.cycloneDXbom().getMetadata();
        assertThat(metadata).isNotNull();
        assertThat(metadata.getTimestamp()).isNotNull();
        assertThat(metadata.getToolChoice()).isNotNull();
        assertThat(metadata.getToolChoice().getServices()).isNotNull();
        assertThat(metadata.getToolChoice().getServices()).hasSize(1);

        Service service = metadata.getToolChoice().getServices().getFirst();
        assertThat(service.getName()).isEqualTo("CBOMkit");
        assertThat(service.getProvider()).isNotNull();
        assertThat(service.getProvider().getName()).isEqualTo("PQCA");

        List<Property> properties = metadata.getProperties();
        assertThat(properties).hasSize(4);
        assertThat(properties)
                .extracting("name", "value")
                .contains(tuple("gitUrl", "https://github.com/keycloak/keycloak"));
        assertThat(properties).extracting("name", "value").contains(tuple("revision", "main"));
        assertThat(properties)
                .extracting("name", "value")
                .contains(tuple("commit", "9c2825eb0e64aa7ea40b8dc3605d37046f6a24cb"));
        assertThat(properties).extracting("name", "value").contains(tuple("subfolder", "core"));
        assertThat(metadata.getComponent()).isNull();
    }

    @Test
    void addMetadataKeepsWhatTheScannerWrote() throws Exception {
        // A scanner's CBOM names its tool, its lifecycle phase and the software it describes.
        CBOMOutputFile output =
                new CBOMOutputFileFactory(
                                CBOMOptions.builder()
                                        .subject(new PackageURL("pkg:generic/app@1.0"))
                                        .build())
                        .createOutputFormat(List.of());
        output.add(List.of(new AES(new DetectionLocation("App.java", 1, 0, List.of(), "test"))));
        CBOM cbom = new CBOM(output.getBom());
        Date scanned = cbom.cycloneDXbom().getMetadata().getTimestamp();

        cbom.addMetadata("https://github.com/keycloak/keycloak", "main", null, null);

        // CBOMkit is named beside the scanner, and the scanner's statements are kept.
        Metadata metadata = cbom.cycloneDXbom().getMetadata();
        assertThat(metadata.getTimestamp()).isSameAs(scanned);
        assertThat(metadata.getToolChoice().getServices())
                .extracting(Service::getName)
                .containsExactly("Sonar Cryptography Plugin", "CBOMkit");
        assertThat(metadata.getLifecycles().getLifecycleChoice())
                .extracting(LifecycleChoice::getPhase)
                .containsExactly(LifecycleChoice.Phase.BUILD);
        assertThat(metadata.getComponent().getPurl()).isEqualTo("pkg:generic/app@1.0");
        assertThat(cbom.cycloneDXbom().getCompositions()).hasSize(1);
        assertThat(cbom.cycloneDXbom().getComponents()).extracting("name").containsExactly("AES");
    }

    @Test
    void addMetadataKeepsTheConfiguredCbomkitVersionWithoutAddingASecondEntry() {
        CBOMOptions options =
                CBOMOptions.builder()
                        .tool(new CBOMOptions.Tool("CBOMkit", "PQCA", "1.2.3"))
                        .build();
        CBOM cbom =
                new CBOM(new CBOMOutputFileFactory(options).createOutputFormat(List.of()).getBom());

        cbom.addMetadata(null, null, null, null);
        cbom.addMetadata(null, null, null, null);

        assertThat(cbom.cycloneDXbom().getMetadata().getToolChoice().getServices())
                .extracting(
                        Service::getName,
                        service -> service.getProvider().getName(),
                        Service::getVersion)
                .containsExactly(tuple("CBOMkit", "PQCA", "1.2.3"));
    }

    @Test
    void addMetadataTwiceReplacesTheRepositoryInformation() {
        CBOM cbom = new CBOM(new Bom());
        cbom.addMetadata("https://github.com/a/a", "main", "1111", "core");
        cbom.addMetadata("https://github.com/b/b", null, "2222", null);

        // Each property and the CBOMkit tool appear once; unsupplied values are kept.
        Metadata metadata = cbom.cycloneDXbom().getMetadata();
        assertThat(metadata.getProperties())
                .extracting("name", "value")
                .containsExactlyInAnyOrder(
                        tuple("gitUrl", "https://github.com/b/b"),
                        tuple("revision", "main"),
                        tuple("commit", "2222"),
                        tuple("subfolder", "core"));
        assertThat(metadata.getToolChoice().getServices())
                .extracting(Service::getName)
                .containsExactly("CBOMkit");
        assertThat(metadata.getComponent()).isNull();
        assertThat(cbom.cycloneDXbom().getCompositions()).isNull();
    }

    @Test
    void testMerge() {
        Bom bom1 = new Bom();
        Component c11 = new Component();
        c11.setName("c11");
        c11.setBomRef("ref_c11");
        bom1.addComponent(c11);
        Component c12 = new Component();
        c12.setName("c12");
        c12.setBomRef("ref_c12");
        bom1.addComponent(c11);
        Dependency d1 = new Dependency("ref_c11");
        d1.addDependency(new Dependency("ref_c12"));
        bom1.addDependency(d1);
        CBOM cbom1 = new CBOM(bom1);

        Bom bom2 = new Bom();
        Component c21 = new Component();
        c21.setName("c21");
        c21.setBomRef("ref_c21");
        bom1.addComponent(c11);
        Component c22 = new Component();
        c22.setName("c22");
        c22.setBomRef("ref_c22");
        bom1.addComponent(c11);
        Dependency d2 = new Dependency("ref_c21");
        d2.addDependency(new Dependency("ref_c22"));
        bom1.addDependency(d2);
        CBOM cbom2 = new CBOM(bom2);

        cbom1.merge(cbom2);
        assertThat(cbom1.cycloneDXbom()).isNotNull();
        assertThat(cbom1.cycloneDXbom().getComponents()).hasSize(4);
        assertThat(cbom1.cycloneDXbom().getDependencies()).hasSize(2);
    }
}
