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
import com.ibm.mapper.model.Configuration;
import com.ibm.mapper.model.Configuration.Setting;
import com.ibm.mapper.model.Credential;
import com.ibm.mapper.model.protocol.TLS;
import com.ibm.output.cyclondx.CBOMOptions;
import com.ibm.output.cyclondx.CBOMOutputFile;
import com.ibm.output.cyclondx.CBOMOutputFileFactory;
import java.util.List;
import java.util.stream.StreamSupport;
import org.cyclonedx.Version;
import org.cyclonedx.generators.BomGeneratorFactory;
import org.cyclonedx.parsers.JsonParser;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

class ConfigurationTest {
    private static final String PATH = "etc/nginx/nginx.conf";

    private final ObjectMapper json = new ObjectMapper();

    @ParameterizedTest
    @EnumSource(
            value = Version.class,
            names = {"VERSION_16", "VERSION_17"})
    void reportsAnyFormatsScopedSettingsAndTheAssetsAtTheirLines(Version version) throws Exception {
        // A scanner supplies nested scopes and lines, and resolves one setting to TLS 1.3.
        Setting protocols = new Setting(List.of("http", "server"), "ssl_protocols", "TLSv1.3", 4);
        Setting key = new Setting(List.of("http", "server"), "ssl_certificate_key", "key.pem", 5);
        Configuration configuration =
                new Configuration(
                        "nginx",
                        PATH,
                        List.of(protocols, key),
                        List.of(
                                new TLS(
                                        new com.ibm.mapper.model.Version(
                                                "1.3", protocols.locationIn(PATH))),
                                new Credential("Private key file", PATH, 5)));
        CBOMOutputFile output =
                new CBOMOutputFileFactory(CBOMOptions.builder().specVersion(version).build())
                        .createOutputFormat(List.of(configuration));
        String serialized = BomGeneratorFactory.createJson(version, output.getBom()).toJsonString();
        assertThat(new JsonParser().validate(serialized, version)).isEmpty();
        JsonNode report = json.readTree(serialized);

        // The configuration is data labelled by its format, and each setting by its scopes and key.
        JsonNode component = named(report, PATH);
        assertThat(component.required("type").asText()).isEqualTo("data");
        assertThat(component.has("properties")).isFalse();
        assertThat(component.required("data"))
                .isEqualTo(
                        json.readTree(
                                """
                                [{
                                  "type":"configuration",
                                  "name":"nginx",
                                  "contents":{"properties":[
                                    {"name":"http:server:ssl_protocols","value":"TLSv1.3"},
                                    {"name":"http:server:ssl_certificate_key","value":"key.pem"}
                                  ]}
                                }]
                                """));

        // The resolved protocol is located at the line and key of the setting it came from.
        assertThat(named(report, "TLSv1.3").at("/evidence/occurrences"))
                .isEqualTo(
                        json.readTree(
                                """
                                [{"location":"%s","line":4,"additionalContext":"http:server:ssl_protocols"}]
                                """
                                        .formatted(PATH)));

        // The configuration depends on both of its assets, including the credential.
        JsonNode credential = named(report, "credential@Private key file");
        assertThat(credential.at("/cryptoProperties/relatedCryptoMaterialProperties/type").asText())
                .isEqualTo("credential");
        assertThat(dependsOn(report, component))
                .containsExactlyInAnyOrder(
                        named(report, "TLSv1.3").required("bom-ref").asText(),
                        credential.required("bom-ref").asText());
    }

    private JsonNode named(JsonNode report, String name) {
        List<JsonNode> matches =
                StreamSupport.stream(report.required("components").spliterator(), false)
                        .filter(c -> name.equals(c.required("name").asText()))
                        .toList();
        assertThat(matches).hasSize(1);
        return matches.getFirst();
    }

    private List<String> dependsOn(JsonNode report, JsonNode component) {
        String ref = component.required("bom-ref").asText();
        return StreamSupport.stream(report.required("dependencies").spliterator(), false)
                .filter(d -> ref.equals(d.required("ref").asText()))
                .flatMap(d -> StreamSupport.stream(d.path("dependsOn").spliterator(), false))
                .map(JsonNode::asText)
                .toList();
    }
}
