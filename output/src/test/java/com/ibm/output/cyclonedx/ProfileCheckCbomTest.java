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

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.github.packageurl.PackageURL;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.PrivateKey;
import com.ibm.mapper.model.Version;
import com.ibm.mapper.model.algorithms.AES;
import com.ibm.mapper.model.algorithms.ECDSA;
import com.ibm.mapper.model.algorithms.SHA2;
import com.ibm.mapper.model.curves.Secp384r1;
import com.ibm.mapper.model.mode.GCM;
import com.ibm.mapper.model.protocol.TLS;
import com.ibm.mapper.utils.DetectionLocation;
import com.ibm.output.cyclondx.CBOMOptions;
import com.ibm.output.cyclondx.CBOMOutputFile;
import com.ibm.output.cyclondx.CBOMOutputFileFactory;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import org.cyclonedx.parsers.JsonParser;
import org.junit.jupiter.api.Test;

/**
 * Writes the document every CBOM path shares, from one fixed set of findings, for the PKIC profile
 * check ({@code .github/workflows/pkic-profile-check.yml}). The SonarQube plugin and the library
 * both serialize {@link CBOMOutputFile}; this is that output with the subject a caller names,
 * before either adds its own metadata.
 */
class ProfileCheckCbomTest {

    private static final Path OUTPUT = Path.of("target", "profile-check", "output-shared.cdx.json");
    private static final String PURL = "pkg:generic/profile-check@1.0.0";

    @Test
    void writesTheSharedDocumentForTheProfileCheck() throws Exception {
        // One asset of each kind a scan reports at the top level: protocol, algorithm and key.
        DetectionLocation location = new DetectionLocation("src/App.java", 12, 8, List.of(), "app");
        List<INode> findings =
                List.of(
                        new TLS(new Version("1.3", location)),
                        new AES(256, new GCM(location), location),
                        new SHA2(256, location),
                        new PrivateKey(new ECDSA(new Secp384r1(location), location)));
        CBOMOutputFile output =
                new CBOMOutputFileFactory(
                                CBOMOptions.builder().subject(new PackageURL(PURL)).build())
                        .createOutputFormat(List.of());
        findings.forEach(finding -> output.add(List.of(finding)));

        // Validate the document as a user receives it with the default version.
        Files.createDirectories(OUTPUT.getParent());
        output.saveTo(OUTPUT.toFile());
        String serialized = Files.readString(OUTPUT);
        assertThat(new JsonParser().validate(serialized, CBOMOptions.DEFAULT.specVersion()))
                .isEmpty();

        // The profile check evaluates the document only when it carries an inventory.
        JsonNode document = new ObjectMapper().readTree(serialized);
        assertThat(document.path("specVersion").asText())
                .isEqualTo(CBOMOptions.DEFAULT.specVersion().getVersionString());
        assertThat(document.path("components").findValuesAsText("name"))
                .contains("TLSv1.3", "AES-256-GCM", "SHA-256");

        // The document states its subject, stage and coverage (PKIC P3 to P6).
        assertThat(document.at("/metadata/component/purl").asText()).isEqualTo(PURL);
        assertThat(document.at("/metadata/lifecycles/0/phase").asText()).isEqualTo("build");
        assertThat(document.at("/compositions/0/aggregate").asText()).isEqualTo("incomplete");
    }
}
