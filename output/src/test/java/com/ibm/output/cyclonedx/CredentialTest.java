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
import com.ibm.mapper.model.Credential;
import com.ibm.output.cyclondx.CBOMOutputFile;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.cyclonedx.parsers.JsonParser;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class CredentialTest {
    @TempDir Path root;
    private final ObjectMapper json = new ObjectMapper();

    @Test
    void preservesDistinctOccurrencesOfEachCredentialType() throws Exception {
        // Two credential types occur on line five, and the token on line two is reported twice.
        String path = "app.conf";
        CBOMOutputFile output = new CBOMOutputFile();
        output.add(
                List.of(new Credential("API token", path, 2), new Credential("Password", path, 5)));
        output.add(
                List.of(
                        new Credential("API token", path, 5),
                        new Credential("API token", path, 2)));

        // Read the occurrences by credential type, regardless of component order.
        Path report = root.resolve("cbom.json");
        output.saveTo(report.toFile());
        JsonNode components = json.readTree(report.toFile()).required("components");
        assertThat(components.size()).isEqualTo(2);
        Map<String, JsonNode> occurrences = new HashMap<>();
        for (JsonNode component : components) {
            occurrences.put(
                    component.required("name").asText(), component.at("/evidence/occurrences"));
        }

        // Only the token occurs on both lines.
        JsonNode line2 = json.createObjectNode().put("location", path).put("line", 2);
        JsonNode line5 = json.createObjectNode().put("location", path).put("line", 5);
        assertThat(occurrences.get("credential@API token").elements())
                .toIterable()
                .containsExactlyInAnyOrder(line2, line5);
        assertThat(occurrences.get("credential@Password").elements())
                .toIterable()
                .containsExactly(line5);
    }

    @Test
    void reportsOnlyCredentialTypeAndPhysicalLocation() throws Exception {
        // Simulate a detector locating a value in a structured file under the scan root.
        Path input = root.resolve("config/settings.json");
        Files.createDirectories(input.getParent());
        String field = "synthetic_field_marker";
        String value = "synthetic_value_marker";
        Files.writeString(
                input,
                """
                {
                  "enabled": true,
                  "%s": "%s"
                }
                """
                        .formatted(field, value));
        int line = 3;
        assertThat(Files.readAllLines(input).get(line - 1)).contains(field, value);

        // Hand the mapper the credential type and the location of the match.
        CBOMOutputFile output = new CBOMOutputFile();
        output.add(List.of(new Credential("API token", root.relativize(input).toString(), line)));

        // Validate the saved report and search the whole document for both source markers.
        Path report = root.resolve("cbom.json");
        output.saveTo(report.toFile());
        String serialized = Files.readString(report);
        assertThat(new JsonParser().validate(serialized, output.getOptions().specVersion()))
                .isEmpty();
        assertThat(serialized).doesNotContain(field, value);

        // Exact material and occurrence objects also rule out a value or source excerpt.
        JsonNode component = json.readTree(serialized).required("components").required(0);
        assertThat(component.at("/cryptoProperties/assetType").asText())
                .isEqualTo("related-crypto-material");
        assertThat(component.at("/cryptoProperties/relatedCryptoMaterialProperties"))
                .isEqualTo(json.createObjectNode().put("type", "credential"));
        assertThat(component.at("/evidence/occurrences"))
                .isEqualTo(
                        json.createArrayNode()
                                .add(
                                        json.createObjectNode()
                                                .put("location", "config/settings.json")
                                                .put("line", 3)));
    }
}
