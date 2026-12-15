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
import com.github.packageurl.MalformedPackageURLException;
import com.github.packageurl.PackageURL;
import com.ibm.mapper.model.CipherSuite;
import com.ibm.mapper.model.ContextualEvidence;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.Version;
import com.ibm.mapper.model.algorithms.AES;
import com.ibm.mapper.model.algorithms.HMAC;
import com.ibm.mapper.model.algorithms.SHA2;
import com.ibm.mapper.model.collections.AssetCollection;
import com.ibm.mapper.model.collections.CipherSuiteCollection;
import com.ibm.mapper.model.functionality.Encrypt;
import com.ibm.mapper.model.mode.CBC;
import com.ibm.mapper.model.protocol.TLS;
import com.ibm.mapper.utils.DetectionLocation;
import com.ibm.output.cyclondx.CBOMOptions;
import com.ibm.output.cyclondx.CBOMOutputFile;
import com.ibm.output.cyclondx.CBOMOutputFileFactory;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.cyclonedx.generators.BomGeneratorFactory;
import org.cyclonedx.model.Bom;
import org.cyclonedx.model.Component;
import org.cyclonedx.model.Property;
import org.cyclonedx.parsers.JsonParser;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class CryptoBehaviorMetadataTest {

    private final String bundle = "test";
    private final DetectionLocation loc =
            new DetectionLocation("test.java", 1, 1, Collections.emptyList(), bundle);
    private final ObjectMapper json = new ObjectMapper();

    private Bom bomOf(List<INode> nodes) {
        return bomOf(CBOMOptions.builder(), nodes);
    }

    private Bom bomOf(CBOMOptions.Builder options, List<INode> nodes) {
        // Behavior-specific tests opt in explicitly; the default output remains inventory-only.
        final CBOMOutputFile outputFile =
                new CBOMOutputFileFactory(options.behaviorsEnabled(true).build())
                        .createOutputFormat(List.of());
        nodes.forEach(node -> outputFile.add(List.of(node)));

        return outputFile.getBom();
    }

    private static CBOMOptions.Builder subject(String purl) {
        try {
            return CBOMOptions.builder().subject(new PackageURL(purl));
        } catch (MalformedPackageURLException e) {
            throw new IllegalArgumentException(e);
        }
    }

    @Test
    void behaviorsAreDisabledByDefault() {
        // Both crypto and auth evidence must leave metadata untouched without an opt-in.
        final CBOMOutputFile outputFile = new CBOMOutputFile();
        outputFile.add(List.of(new AES(loc), new ContextualEvidence("JWT", loc)));

        final Bom bom = outputFile.getBom();
        assertThat(bom.getMetadata().getComponent()).isNull();
        assertThat(bom.getComponents()).extracting(Component::getName).containsExactly("AES");
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void factoryAppliesBehaviorSettingWithoutChangingInventory(boolean enabled) {
        // The factory passes the analysis setting through before collecting evidence.
        final CBOMOutputFile outputFile =
                new CBOMOutputFileFactory(CBOMOptions.builder().behaviorsEnabled(enabled).build())
                        .createOutputFormat(
                                List.of(new AES(loc), new ContextualEvidence("JWT", loc)));

        // Repeated serialization keeps the setting and the crypto inventory intact.
        for (int attempt = 0; attempt < 2; attempt++) {
            final Bom bom = outputFile.getBom();
            assertThat(bom.getComponents()).extracting(Component::getName).containsExactly("AES");
            if (enabled) {
                assertThat(bom.getMetadata().getComponent().getProperties())
                        .extracting(Property::getName)
                        .containsExactly("cbomkit:behaviors");
            } else {
                assertThat(bom.getMetadata().getComponent()).isNull();
            }
        }
    }

    private Map<String, String> idsByBehavior(Component component) throws Exception {
        final Map<String, String> ids = new HashMap<>();
        for (JsonNode instance : behaviorDocument(component).get("instances")) {
            ids.put(instance.get("behavior").asText(), instance.get("bom-ref").asText());
        }
        return ids;
    }

    private JsonNode behaviorDocument(Component component) throws Exception {
        final Property property =
                component.getProperties().stream()
                        .filter(p -> p.getName().equals("cbomkit:behaviors"))
                        .findFirst()
                        .orElseThrow();
        return json.readTree(property.getValue());
    }

    @Test
    void aggregatesBehaviorsOfWholeScanOntoMetadataComponent() throws Exception {
        // Collect crypto operations from several assets in the same application.
        final AES aes = new AES(loc);
        aes.put(new Encrypt(loc));
        final Bom bom = bomOf(List.of(aes, new SHA2(256, loc), new HMAC(loc)));

        // Store sorted behavior instances in one JSON-valued property.
        final Component metaComponent = bom.getMetadata().getComponent();
        assertThat(metaComponent).isNotNull();
        assertThat(metaComponent.getType()).isEqualTo(Component.Type.APPLICATION);
        assertThat(metaComponent.getName()).isEqualTo("scanned-application");
        assertThat(metaComponent.getBomRef()).isEqualTo("scanned-application");
        assertThat(metaComponent.getProperties()).hasSize(1);
        final JsonNode document = behaviorDocument(metaComponent);
        final JsonNode instances = document.get("instances");
        assertThat(instances.isArray()).isTrue();
        assertThat(instances.findValuesAsText("behavior"))
                .containsExactly(
                        "security:cryptography:encryptsData",
                        "security:cryptography:ensuresConfidentiality",
                        "security:cryptography:ensuresIntegrity",
                        "security:cryptography:hashesData");

        // Every instance references the application and has its own ID.
        assertThat(instances.findValuesAsText("bom-ref")).doesNotHaveDuplicates();
        for (JsonNode instance : instances) {
            assertThat(instance.path("bom-ref").asText())
                    .isNotBlank()
                    .isNotEqualTo(metaComponent.getBomRef());
            assertThat(instance.get("actors").size()).isEqualTo(1);
            assertThat(instance.get("actors").get(0).asText()).isEqualTo(metaComponent.getBomRef());
        }

        // Static findings do not supply runtime details or ordered flows.
        assertThat(document.size()).isEqualTo(1);
        for (JsonNode instance : instances) {
            assertThat(instance.size()).isEqualTo(3);
            assertThat(instance.has("acknowledgment")).isFalse();
            assertThat(instance.has("trigger")).isFalse();
            assertThat(instance.has("targets")).isFalse();
        }
    }

    @Test
    void authInterfaceUnlocksAuthenticatesAndValidatesToken() throws Exception {
        final AES aes = new AES(loc);
        aes.put(new Encrypt(loc));
        final Bom bom = bomOf(List.of(aes, new ContextualEvidence("JWT", loc)));

        final JsonNode document = behaviorDocument(bom.getMetadata().getComponent());
        assertThat(document.get("instances").findValuesAsText("behavior"))
                .contains("security:cryptography:authenticates")
                .contains("security:cryptography:validatesToken")
                .contains("security:cryptography:encryptsData");
    }

    @Test
    void noMetadataComponentWhenNoBehaviorsDetected() {
        // A functionality without an algorithm contributes no behaviors.
        final Bom bom = bomOf(List.of(new Encrypt(loc)));
        assertThat(bom.getMetadata().getComponent()).isNull();
    }

    @Test
    void protocolCipherSuiteConstituentsContributeBehaviors() throws Exception {
        // Include an algorithm nested inside a protocol cipher suite.
        final TLS tls = new TLS(new Version("1.3", loc));
        final CipherSuite cipherSuite = new CipherSuite("TLS_DHE_DSS_WITH_AES_256_CBC_SHA256", loc);
        final AES aes = new AES(256, new CBC(loc), loc);
        final AssetCollection assetCollection = new AssetCollection(List.of(aes));
        cipherSuite.put(assetCollection);
        tls.put(new CipherSuiteCollection(List.of(cipherSuite)));

        final Bom bom = bomOf(List.of(tls));

        // The nested cipher contributes its fallback behaviors.
        final Component metaComponent = bom.getMetadata().getComponent();
        assertThat(metaComponent).isNotNull();
        final JsonNode document = behaviorDocument(metaComponent);
        assertThat(document.get("instances").findValuesAsText("behavior"))
                .contains(
                        "security:cryptography:decryptsData",
                        "security:cryptography:encryptsData",
                        "security:cryptography:ensuresConfidentiality");
    }

    @Test
    void authOnlyScanHasBehaviorInstancesWithoutCryptoComponents() throws Exception {
        final Bom bom = bomOf(List.of(new ContextualEvidence("JWT", loc)));
        assertThat(bom.getComponents()).isEmpty();
        assertThat(
                        behaviorDocument(bom.getMetadata().getComponent())
                                .get("instances")
                                .findValuesAsText("behavior"))
                .containsExactly(
                        "security:cryptography:authenticates",
                        "security:cryptography:validatesToken");
    }

    @Test
    void behaviorsJoinTheNamedSubjectsProperties() throws Exception {
        // The CBOM names its subject, which carries its subject type already.
        final AES aes = new AES(loc);
        aes.put(new Encrypt(loc));
        final Bom bom = bomOf(subject("pkg:maven/com.example/checkout-api@1.2.3"), List.of(aes));

        // The behaviors are added beside the subject type, with the subject as their actor.
        final Component application = bom.getMetadata().getComponent();
        assertThat(application.getName()).isEqualTo("checkout-api");
        assertThat(application.getVersion()).isEqualTo("1.2.3");
        assertThat(application.getProperties())
                .extracting(Property::getName)
                .containsExactly("pkic:profile:subjectType", "cbomkit:behaviors");
        assertThat(behaviorDocument(application).get("instances"))
                .isNotEmpty()
                .allSatisfy(instance ->
                        assertThat(instance.at("/actors/0").asText())
                                .isEqualTo(application.getBomRef()));
    }

    @Test
    void instanceIdsStayStableAsBehaviorsGrow() throws Exception {
        // Save the instance IDs before the scan finds another behavior.
        final CBOMOutputFile outputFile =
                new CBOMOutputFileFactory(CBOMOptions.builder().behaviorsEnabled(true).build())
                        .createOutputFormat(List.of());
        outputFile.add(List.of(new SHA2(256, loc)));
        final Map<String, String> before =
                idsByBehavior(outputFile.getBom().getMetadata().getComponent());

        // Writing the CBOM again adds the new behavior without changing the existing IDs.
        outputFile.add(List.of(new ContextualEvidence("API_KEY", loc)));
        final Component application = outputFile.getBom().getMetadata().getComponent();
        assertThat(application.getProperties()).hasSize(1);
        final Map<String, String> after = idsByBehavior(application);
        assertThat(after).containsAllEntriesOf(before);
        assertThat(after.keySet())
                .containsExactlyInAnyOrder(
                        "security:cryptography:authenticates",
                        "security:cryptography:ensuresIntegrity",
                        "security:cryptography:hashesData");
    }

    @Test
    void instanceIdsDoNotDependOnTheSubject() throws Exception {
        // The actor's reference is the same whether or not the CBOM names its subject.
        final Bom unnamed = bomOf(List.of(new SHA2(256, loc)));
        final Bom named =
                bomOf(subject("pkg:generic/checkout-api@1.2.3"), List.of(new SHA2(256, loc)));

        // So naming the subject, or releasing a new version, keeps every instance ID.
        assertThat(idsByBehavior(named.getMetadata().getComponent()))
                .isEqualTo(idsByBehavior(unnamed.getMetadata().getComponent()));
    }

    @Test
    void noBehaviorsLeaveTheNamedSubjectUntouched() {
        // A functionality without an algorithm contributes no behaviors.
        final Bom bom = bomOf(subject("pkg:generic/checkout-api"), List.of(new Encrypt(loc)));

        assertThat(bom.getMetadata().getComponent().getProperties())
                .extracting(Property::getName)
                .containsExactly("pkic:profile:subjectType");
    }

    @Test
    void serializesAsAValidCycloneDx16Property() throws Exception {
        // Generate the actual 1.6 document, including the JSON-encoded property value.
        final Bom bom =
                bomOf(
                        CBOMOptions.builder().specVersion(org.cyclonedx.Version.VERSION_16),
                        List.of(new ContextualEvidence("JWT", loc)));
        final String serialized =
                BomGeneratorFactory.createJson(org.cyclonedx.Version.VERSION_16, bom)
                        .toJsonString();
        final JsonNode document = json.readTree(serialized);

        // The behavior container is carried as a string inside a standard 1.6 property.
        assertThat(new JsonParser().validate(serialized, org.cyclonedx.Version.VERSION_16))
                .isEmpty();
        assertThat(document.get("specVersion").asText()).isEqualTo("1.6");
        assertThat(document.has("behaviors")).isFalse();
        final JsonNode property = document.at("/metadata/component/properties/0");
        assertThat(property.get("name").asText()).isEqualTo("cbomkit:behaviors");
        assertThat(property.get("value").isTextual()).isTrue();
        assertThat(json.readTree(property.get("value").asText()))
                .isEqualTo(behaviorDocument(bom.getMetadata().getComponent()));
    }
}
