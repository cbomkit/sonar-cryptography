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
import com.ibm.mapper.mapper.openssl.OpenSslTlsMapper;
import com.ibm.mapper.mapper.ssl.CipherSuiteMapper;
import com.ibm.mapper.model.Configuration;
import com.ibm.mapper.model.Configuration.Setting;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.utils.DetectionLocation;
import com.ibm.output.cyclondx.CBOMOutputFile;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import java.util.stream.StreamSupport;
import org.cyclonedx.generators.BomGeneratorFactory;
import org.cyclonedx.parsers.JsonParser;
import org.junit.jupiter.api.Test;

/**
 * An OpenSSL configuration as a scanner reports it: the scanner parses the file and resolves the
 * settings with the shared mappers, and the report keeps every setting in its section.
 */
class OpenSslConfigurationTest {
    private static final String FIXTURE = "src/test/files/openssl/openssl.cnf";
    private static final String PATH = "etc/ssl/openssl.cnf";
    private static final String SECTION = "system_default_sect";

    private static final Pattern SECTION_HEADER =
            Pattern.compile("\\s*\\[\\s*([^\\]\\s]+)\\s*]\\s*");
    private static final Pattern DIRECTIVE = Pattern.compile("\\s*([^=#\\s]+)\\s*=\\s*(.*?)\\s*");
    private static final Set<String> TLS_DIRECTIVES =
            Set.of("MinProtocol", "MaxProtocol", "CipherString", "Ciphersuites", "Groups");

    private final ObjectMapper json = new ObjectMapper();

    @Test
    void preservesTheSectionScopedSettingsOfTheFixture() throws Exception {
        JsonNode report = report(resolve(fixtureSettings()));

        // The configuration is one data component at its logical path.
        JsonNode configuration = configuration(report);
        assertThat(configuration.required("name").asText()).isEqualTo(PATH);
        assertThat(configuration.at("/evidence/occurrences"))
                .isEqualTo(json.readTree("[{\"location\":\"" + PATH + "\"}]"));
        assertThat(configuration.at("/data/0/type").asText()).isEqualTo("configuration");
        assertThat(configuration.at("/data/0/name").asText()).isEqualTo("openssl");

        // Each declaration keeps its section, its directive, its role and its full value.
        assertThat(configuration.at("/data/0/contents/properties"))
                .isEqualTo(
                        json.readTree(
                                """
                                [
                                  {"name":"system_default_sect:MinProtocol","value":"TLSv1.2"},
                                  {"name":"system_default_sect:MaxProtocol","value":"TLSv1.3"},
                                  {"name":"system_default_sect:CipherString",
                                   "value":"ECDHE-ECDSA-AES256-GCM-SHA384:DHE-RSA-AES256-GCM-SHA384"},
                                  {"name":"system_default_sect:Ciphersuites",
                                   "value":"TLS_AES_128_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256"},
                                  {"name":"system_default_sect:Groups",
                                   "value":"*X25519MLKEM768:X25519/P-256"}
                                ]
                                """));

        // Both bounds map to their protocol version, located at the line and directive that set
        // it.
        assertThat(protocol(report, "TLSv1.2").at("/evidence/occurrences"))
                .isEqualTo(
                        json.readTree(
                                """
                                [{"location":"%s","line":13,
                                  "additionalContext":"system_default_sect:MinProtocol"}]
                                """
                                        .formatted(PATH)));
        assertThat(
                        protocol(report, "TLSv1.3")
                                .at("/evidence/occurrences")
                                .findValuesAsText("additionalContext"))
                .containsExactlyInAnyOrder(
                        "system_default_sect:MaxProtocol", "system_default_sect:Ciphersuites");

        // The two TLS 1.2 suites stay with CipherString and the two TLS 1.3 suites with
        // Ciphersuites.
        assertThat(suitesOf(protocol(report, "TLS")))
                .containsExactly(
                        "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
                        "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384");
        assertThat(protocol(report, "TLS").at("/evidence/occurrences/0/additionalContext").asText())
                .isEqualTo("system_default_sect:CipherString");
        assertThat(suitesOf(protocol(report, "TLSv1.3")))
                .containsExactly("TLS_AES_128_GCM_SHA256", "TLS_CHACHA20_POLY1305_SHA256");

        // The hybrid and the standalone X25519 share an algorithm at the same setting.
        JsonNode x25519 = named(report, "x25519");
        JsonNode kem = named(report, "ML-KEM-768");
        JsonNode p256 = named(report, "ECDH-secp256r1");
        for (JsonNode group : List.of(x25519, kem, p256)) {
            assertThat(group.at("/evidence/occurrences").size()).isEqualTo(1);
            assertThat(group.at("/evidence/occurrences/0/additionalContext").asText())
                    .isEqualTo("system_default_sect:Groups");
            assertThat(group.at("/evidence/occurrences/0/line").asInt()).isEqualTo(17);
        }
        assertThat(x25519.at("/cryptoProperties/oid").asText()).isEqualTo("1.3.101.110");
        assertThat(kem.at("/cryptoProperties/algorithmProperties/parameterSetIdentifier").asText())
                .isEqualTo("768");
        assertThat(p256.at("/cryptoProperties/algorithmProperties/curve").asText())
                .isEqualTo("secp256r1");

        // The ECDHE cipher suite names no curve and must reference the generic ECDH component.
        JsonNode ecdh = named(report, "ECDH");
        assertThat(ecdh.at("/cryptoProperties/algorithmProperties/curve").isMissingNode()).isTrue();
        assertThat(
                        protocol(report, "TLS")
                                .at(
                                        "/cryptoProperties/protocolProperties/cipherSuites/0/algorithms"))
                .extracting(JsonNode::asText)
                .contains(ref(ecdh))
                .doesNotContain(ref(p256));

        // The configuration depends on every asset it configures.
        assertThat(dependsOn(report, configuration))
                .containsExactlyInAnyOrder(
                        ref(protocol(report, "TLSv1.2")),
                        ref(protocol(report, "TLSv1.3")),
                        ref(protocol(report, "TLS")),
                        ref(x25519),
                        ref(kem),
                        ref(p256));
        assertAllReferencesResolve(report);
    }

    @Test
    void keepsTheFullOrderedGroupListAndTheUnresolvedCipherStringExpression() throws Exception {
        // DEFAULT is an expression OpenSSL expands, so the scanner resolves no suite from it.
        JsonNode report =
                report(
                        new Configuration(
                                "openssl",
                                PATH,
                                List.of(
                                        new Setting(
                                                List.of(SECTION),
                                                "Groups",
                                                "X25519MLKEM768:X25519:P-256"),
                                        new Setting(List.of(SECTION), "CipherString", "DEFAULT")),
                                List.of()));

        // The data keeps each value as written, including names nothing resolves.
        JsonNode configuration = configuration(report);
        assertThat(property(configuration, "system_default_sect:Groups"))
                .containsExactly("X25519MLKEM768:X25519:P-256");
        assertThat(property(configuration, "system_default_sect:CipherString"))
                .containsExactly("DEFAULT");
        assertThat(names(report)).containsExactly(PATH);
        assertThat(components(report).flatMap(c -> suitesOf(c).stream())).isEmpty();
        assertAllReferencesResolve(report);
    }

    @Test
    void preservesEachSectionsValueForTheSameDirective() throws Exception {
        Setting modern = new Setting(List.of(SECTION), "MinProtocol", "TLSv1.2");
        Setting legacy = new Setting(List.of("legacy_sect"), "MinProtocol", "TLSv1");
        Setting none = new Setting(List.of("legacy_sect"), "MaxProtocol", "None");
        JsonNode report = report(resolve(List.of(modern, legacy, none)));

        // Both sections keep their own minimum, and None stays a value without a protocol.
        JsonNode configuration = configuration(report);
        assertThat(property(configuration, "system_default_sect:MinProtocol"))
                .containsExactly("TLSv1.2");
        assertThat(property(configuration, "legacy_sect:MinProtocol")).containsExactly("TLSv1");
        assertThat(property(configuration, "legacy_sect:MaxProtocol")).containsExactly("None");

        // Each minimum maps to its own version, located at the section that sets it.
        assertThat(
                        protocol(report, "TLSv1.2")
                                .at("/evidence/occurrences/0/additionalContext")
                                .asText())
                .isEqualTo("system_default_sect:MinProtocol");
        assertThat(
                        protocol(report, "TLSv1.0")
                                .at("/evidence/occurrences/0/additionalContext")
                                .asText())
                .isEqualTo("legacy_sect:MinProtocol");
        assertThat(names(report)).containsExactlyInAnyOrder(PATH, "TLSv1.2", "TLSv1.0");
        assertAllReferencesResolve(report);
    }

    @Test
    void mergesSuitesOfOneProtocolAndResolvesEveryAlgorithmReference() throws Exception {
        // A source finding and two sections report suites of the same unversioned protocol.
        DetectionLocation source = new DetectionLocation("Server.java", 3, 0, List.of(), "jdk");
        Setting modern =
                new Setting(
                        List.of(SECTION),
                        "CipherString",
                        "ECDHE-RSA-AES256-GCM-SHA384:!AES128-SHA");
        Setting legacy = new Setting(List.of("legacy_sect"), "CipherString", "AES128-SHA:HIGH");
        CBOMOutputFile output = new CBOMOutputFile();
        output.add(
                List.of(
                        new CipherSuiteMapper()
                                .parse("TLS_RSA_WITH_AES_128_CBC_SHA", source)
                                .orElseThrow()));
        output.add(List.of(resolve(List.of(modern, legacy))));
        JsonNode report = document(output);

        // The protocol lists every suite once, and every algorithm it names is in the report.
        assertThat(suitesOf(protocol(report, "TLS")))
                .containsExactly(
                        "TLS_RSA_WITH_AES_128_CBC_SHA", "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384");
        assertThat(
                        protocol(report, "TLS")
                                .at("/evidence/occurrences")
                                .findValuesAsText("additionalContext"))
                .containsExactlyInAnyOrder(
                        "system_default_sect:CipherString", "legacy_sect:CipherString");
        assertAllReferencesResolve(report);
    }

    @Test
    void reportsTheSameSettingsOnceWhenAddedTwice() throws Exception {
        Configuration configuration = resolve(fixtureSettings());
        CBOMOutputFile output = new CBOMOutputFile();
        output.add(List.of(configuration));
        output.add(List.of(configuration.deepCopy()));
        JsonNode report = document(output);

        JsonNode merged = configuration(report);
        assertThat(merged.required("data").size()).isEqualTo(1);
        assertThat(merged.at("/data/0/contents/properties").size()).isEqualTo(5);
        assertThat(merged.at("/evidence/occurrences").size()).isEqualTo(1);
        assertThat(suitesOf(protocol(report, "TLSv1.3"))).hasSize(2);
        assertAllReferencesResolve(report);
    }

    @Test
    void addsTheSettingsTheSameFileGainsInAnotherScan() throws Exception {
        Setting min = new Setting(List.of(SECTION), "MinProtocol", "TLSv1.2");
        Setting max = new Setting(List.of(SECTION), "MaxProtocol", "TLSv1.3");
        CBOMOutputFile output = new CBOMOutputFile();
        output.add(List.of(new Configuration("openssl", PATH, List.of(min), List.of())));
        output.add(List.of(new Configuration("openssl", PATH, List.of(max, min), List.of())));
        JsonNode report = document(output);

        // One configuration lists each setting once, in the order it was first reported.
        assertThat(configuration(report).at("/data/0/contents/properties"))
                .isEqualTo(
                        json.readTree(
                                """
                                [
                                  {"name":"system_default_sect:MinProtocol","value":"TLSv1.2"},
                                  {"name":"system_default_sect:MaxProtocol","value":"TLSv1.3"}
                                ]
                                """));
    }

    /** The TLS settings of the fixture, read the way a calling scanner would read them. */
    private static List<Setting> fixtureSettings() throws Exception {
        List<Setting> settings = new ArrayList<>();
        String section = "default";
        List<String> lines = Files.readAllLines(Path.of(FIXTURE));
        for (int i = 0; i < lines.size(); i++) {
            Matcher header = SECTION_HEADER.matcher(lines.get(i));
            Matcher directive = DIRECTIVE.matcher(lines.get(i));
            if (header.matches()) {
                section = header.group(1);
            } else if (directive.matches() && TLS_DIRECTIVES.contains(directive.group(1))) {
                settings.add(
                        new Setting(
                                List.of(section), directive.group(1), directive.group(2), i + 1));
            }
        }
        return settings;
    }

    private static Configuration resolve(List<Setting> settings) {
        OpenSslTlsMapper mapper = new OpenSslTlsMapper();
        List<INode> assets = new ArrayList<>();
        for (Setting setting : settings) {
            DetectionLocation location = setting.locationIn(PATH);
            String value = setting.value();
            switch (setting.key()) {
                case "MinProtocol", "MaxProtocol" ->
                        mapper.protocolBound(value, location).ifPresent(assets::add);
                case "CipherString" -> mapper.cipherString(value, location).ifPresent(assets::add);
                case "Ciphersuites" -> mapper.cipherSuites(value, location).ifPresent(assets::add);
                case "Groups" -> assets.addAll(mapper.groups(value, location));
                default -> throw new AssertionError(setting.key());
            }
        }
        return new Configuration("openssl", PATH, settings, assets);
    }

    private JsonNode report(Configuration configuration) throws Exception {
        CBOMOutputFile output = new CBOMOutputFile();
        output.add(List.of(configuration));
        return document(output);
    }

    private JsonNode document(CBOMOutputFile output) throws Exception {
        // Validate the serialized report against the CycloneDX 1.6 schema.
        String serialized =
                BomGeneratorFactory.createJson(org.cyclonedx.Version.VERSION_16, output.getBom())
                        .toJsonString();
        assertThat(new JsonParser().validate(serialized, org.cyclonedx.Version.VERSION_16))
                .isEmpty();
        return json.readTree(serialized);
    }

    /** Every reference to a component, from any field, names a component in the report. */
    private void assertAllReferencesResolve(JsonNode report) {
        Set<String> refs = components(report).map(this::ref).collect(Collectors.toSet());
        assertThat(refs).hasSize(report.required("components").size());
        Set<String> referenced = new HashSet<>();
        components(report)
                .forEach(component -> {
                    JsonNode protocol = component.at("/cryptoProperties/protocolProperties");
                    protocol.path("cryptoRefArray").forEach(ref -> referenced.add(ref.asText()));
                    protocol.path("cipherSuites")
                            .forEach(suite ->
                                    suite.path("algorithms")
                                            .forEach(ref -> referenced.add(ref.asText())));
                });
        report.path("dependencies")
                .forEach(dependency -> {
                    referenced.add(dependency.required("ref").asText());
                    dependency.path("dependsOn").forEach(ref -> referenced.add(ref.asText()));
                });
        assertThat(refs).containsAll(referenced);
    }

    private Stream<JsonNode> components(JsonNode report) {
        return StreamSupport.stream(report.required("components").spliterator(), false);
    }

    private JsonNode configuration(JsonNode report) {
        return only(components(report).filter(c -> "data".equals(c.at("/type").asText())));
    }

    private List<String> names(JsonNode report) {
        return components(report).map(c -> c.required("name").asText()).toList();
    }

    private JsonNode named(JsonNode report, String name) {
        return only(components(report).filter(c -> name.equals(c.required("name").asText())));
    }

    private JsonNode protocol(JsonNode report, String name) {
        JsonNode protocol = named(report, name);
        assertThat(protocol.at("/cryptoProperties/assetType").asText()).isEqualTo("protocol");
        return protocol;
    }

    private JsonNode only(Stream<JsonNode> matches) {
        List<JsonNode> list = matches.toList();
        assertThat(list).hasSize(1);
        return list.getFirst();
    }

    private String ref(JsonNode component) {
        return component.required("bom-ref").asText();
    }

    private List<String> suitesOf(JsonNode component) {
        return StreamSupport.stream(
                        component
                                .at("/cryptoProperties/protocolProperties/cipherSuites")
                                .spliterator(),
                        false)
                .map(suite -> suite.required("name").asText())
                .toList();
    }

    private List<String> property(JsonNode configuration, String qualifiedKey) {
        return StreamSupport.stream(
                        configuration.at("/data/0/contents/properties").spliterator(), false)
                .filter(p -> qualifiedKey.equals(p.required("name").asText()))
                .map(p -> p.required("value").asText())
                .toList();
    }

    private List<String> dependsOn(JsonNode report, JsonNode component) {
        Map<String, List<String>> graph =
                StreamSupport.stream(report.required("dependencies").spliterator(), false)
                        .collect(
                                Collectors.toMap(
                                        d -> d.required("ref").asText(),
                                        d ->
                                                StreamSupport.stream(
                                                                d.path("dependsOn").spliterator(),
                                                                false)
                                                        .map(JsonNode::asText)
                                                        .toList()));
        return graph.getOrDefault(ref(component), List.of());
    }
}
